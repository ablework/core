//! Bounded interpreter for pure scaffold code.
//!
//! Obfuscators build a small machine out of ordinary JavaScript: a string array,
//! accessor functions, proxies, and a rotation prologue. Recovering it with regexes
//! is fragile, so this module models the subset of ECMAScript those scaffolds use.
//!
//! It is deliberately not a JavaScript engine:
//!
//! - there is no host access: an unknown identifier, method, or node aborts;
//! - there is no clock, randomness, regex, or module loading;
//! - every statement and expression draws from a step budget, and call depth is
//!   capped, so a malformed loop cannot stall the pipeline;
//! - values live in arenas owned by the machine, so evaluation cannot escape.
//!
//! A successful evaluation therefore describes exactly the effects the model
//! observed. If anything is outside the model, the caller gets an error and leaves
//! the source untouched.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use indexmap::IndexMap; //low-k insertion-ordered objects
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::Visit;
use oxc_span::Span;
use oxc_syntax::operator::{
    AssignmentOperator, BinaryOperator, LogicalOperator, UnaryOperator, UpdateOperator,
};
use oxc_syntax::scope::ScopeFlags;

/// Total operations allowed per module before evaluation is abandoned.
/// Step ceiling for one evaluation.
///
/// A 100-round rotation over a 112-string array with an RC4 decoder costs
/// roughly 26 million steps: every round decodes eleven strings, each running
/// two 256-entry cipher loops. Legitimate preludes therefore need far more than
/// the old 20 million ceiling, while the limit still bounds a decoder whose
/// rotation never converges.
const MAX_STEPS: u64 = 64_000_000;
const MAX_DEPTH: usize = 64;
const MAX_PRELUDE_DEPTH: u8 = 8;
const MAX_STRING: usize = 1 << 20;
const MAX_ARRAY: usize = 100_000;
const MAX_RENDER: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value {
    Undefined,
    Null,
    Bool(bool),
    Num(f64),
    /// Index into [`Machine::strings`].
    Str(usize),
    /// Index into [`Machine::arrays`].
    Array(usize),
    /// Index into [`Machine::objects`].
    Object(usize),
    /// Index into [`Machine::bytes`] (`Uint8Array` / typed byte buffers).
    Bytes(usize),
    /// Index into [`Machine::dataviews`] (`new DataView(buffer, offset, len)`).
    DataView(usize),
    /// 128-bit signed JavaScript `BigInt`.
    BigInt(i128),
    /// Index into [`Machine::proxies`] (`new Proxy(target, handler)`).
    Proxy(usize),
    /// Index into [`Machine::functions`].
    Function(usize),
    Builtin(Builtin),
    /// Static partial-evaluation symbolic value indexing [`Machine::unknowns`].
    Unknown(usize),
}

/// Abstract domain metadata carried by [`Value::Unknown`].
#[derive(Debug, Clone, Default)]
pub(crate) struct SymbolicHint {
    pub ty: crate::analysis::domain::JsTypeBitset,
    pub int_range: Option<(i32, i32)>,
    pub known_props: IndexMap<String, Value>,
}

/// Backing record for `new Proxy(target, handler)`. Only the traps that the
/// evaluator models are retained; a missing trap forwards to the target.
#[derive(Debug, Clone, Copy)]
pub struct ProxyData {
    pub target: Value,
    pub get: Option<Value>,
    pub has: Option<Value>,
    pub own_keys: Option<Value>,
    pub get_own_property_descriptor: Option<Value>,
    pub apply: Option<Value>,
    pub construct: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    ParseInt,
    ParseFloat,
    IsNaN,
    IsFinite,
    Number,
    String,
    Boolean,
    AtoB,
    BtoA,
    DecodeUri,
    EncodeUri,
    Unescape,
    Escape,
    StringFromCharCode,
    StringFromCodePoint,
    StringSplit,
    ArrayReverse,
    ArrayJoin,
    MathObject,
    MathAbs,
    MathFloor,
    MathCeil,
    MathRound,
    MathTrunc,
    MathMin,
    MathMax,
    MathPow,
    MathSqrt,
    MathImul,
    MathSign,
    MathLog,
    ArrayObject,
    ArrayPrototype,
    ArrayIsArray,
    ArrayFrom,
    ObjectObject,
    ObjectKeys,
    ObjectValues,
    ObjectEntries,
    ObjectDefineProperty,
    ObjectGetOwnPropertyDescriptor,
    ObjectAssign,
    ObjectGetPrototypeOf,
    NumberPrototype,
    NumberToString,
    BooleanPrototype,
    SymbolObject,
    SymbolToPrimitive,
    CryptoObject,
    CryptoSubtleObject,
    CryptoSubtleImportKey,
    CryptoSubtleDecrypt,
    CryptoSubtleDigest,
    JsonObject,
    JsonParse,
    JsonStringify,
    RegExpCreate,
    BigInt,
    ArrayBuffer,
    DataView,
    Uint8Array,
    Uint8ArrayFrom,
    Uint16Array,
    Int32Array,
    Uint32Array,
    PakoObject,
    ZlibObject,
    InflateZlib,
    InflateRaw,
    InflateGzip,
    TextDecoder,
    TextEncoder,
    BufferObject,
    BufferFrom,
    ReflectObject,
    ReflectGet,
    ReflectSet,
    ReflectHas,
    ReflectOwnKeys,
    ReflectDeleteProperty,
    ReflectApply,
    ReflectDefineProperty,
    ReflectGetOwnPropertyDescriptor,
    Proxy,
    /// A method read off `Array.prototype` as a value, e.g. `[]["at"]`.
    ///
    /// Obfuscators use the method object only to reach its constructor:
    /// `[]["at"]["constructor"]` is `Function` in JavaScript. Keeping the
    /// method name lets `toString` produce the same native source text the
    /// source indexes into.
    ArrayMethod(&'static str),
    /// The `Function` constructor. Calling it with source text builds a
    /// callable function, which is how `Function("...")()` packers run.
    Function,
    AsyncFunction,
    GeneratorFunction,
    AsyncGeneratorFunction,
    /// The `eval` function. Its argument is parsed and run as global code.
    Eval,
}

/// JavaScript-visible name of a builtin function object.
///
/// `fn.name` is part of the language surface, and JSFuck reads it to spell
/// characters it cannot build from the fixed `true`/`false`/`undefined` words.
pub(crate) fn builtin_name(builtin: Builtin) -> Option<&'static str> {
    Some(match builtin {
        Builtin::ParseInt => "parseInt",
        Builtin::ParseFloat => "parseFloat",
        Builtin::IsNaN => "isNaN",
        Builtin::IsFinite => "isFinite",
        Builtin::Number => "Number",
        Builtin::String => "String",
        Builtin::Boolean => "Boolean",
        Builtin::AtoB => "atob",
        Builtin::BtoA => "btoa",
        Builtin::DecodeUri => "decodeURIComponent",
        Builtin::EncodeUri => "encodeURIComponent",
        Builtin::Unescape => "unescape",
        Builtin::Escape => "escape",
        Builtin::StringFromCharCode => "fromCharCode",
        Builtin::StringFromCodePoint => "fromCodePoint",
        Builtin::StringSplit => "split",
        Builtin::ArrayReverse => "reverse",
        Builtin::ArrayJoin => "join",
        Builtin::MathObject => "Math",
        Builtin::MathAbs => "abs",
        Builtin::MathFloor => "floor",
        Builtin::MathCeil => "ceil",
        Builtin::MathRound => "round",
        Builtin::MathTrunc => "trunc",
        Builtin::MathMin => "min",
        Builtin::MathMax => "max",
        Builtin::MathPow => "pow",
        Builtin::MathSqrt => "sqrt",
        Builtin::MathImul => "imul",
        Builtin::MathSign => "sign",
        Builtin::MathLog => "log",
        Builtin::ArrayObject => "Array",
        Builtin::ArrayPrototype => "Array.prototype",
        Builtin::ArrayIsArray => "isArray",
        Builtin::ArrayFrom => "from",
        Builtin::ObjectObject => "Object",
        Builtin::ObjectKeys => "keys",
        Builtin::ObjectValues => "values",
        Builtin::ObjectEntries => "entries",
        Builtin::ObjectDefineProperty => "defineProperty",
        Builtin::ObjectGetOwnPropertyDescriptor => "getOwnPropertyDescriptor",
        Builtin::ObjectAssign => "assign",
        Builtin::ObjectGetPrototypeOf => "getPrototypeOf",
        Builtin::NumberPrototype => "Number.prototype",
        Builtin::NumberToString => "toString",
        Builtin::BooleanPrototype => "Boolean.prototype",
        Builtin::SymbolObject => "Symbol",
        Builtin::SymbolToPrimitive => "Symbol.toPrimitive",
        Builtin::CryptoObject => "crypto",
        Builtin::CryptoSubtleObject => "subtle",
        Builtin::CryptoSubtleImportKey => "importKey",
        Builtin::CryptoSubtleDecrypt => "decrypt",
        Builtin::CryptoSubtleDigest => "digest",
        Builtin::JsonObject => "JSON",
        Builtin::JsonParse => "parse",
        Builtin::JsonStringify => "stringify",
        Builtin::RegExpCreate => "RegExp",
        Builtin::BigInt => "BigInt",
        Builtin::ArrayBuffer => "ArrayBuffer",
        Builtin::DataView => "DataView",
        Builtin::Uint8Array => "Uint8Array",
        Builtin::Uint8ArrayFrom => "from",
        Builtin::Uint16Array => "Uint16Array",
        Builtin::Int32Array => "Int32Array",
        Builtin::Uint32Array => "Uint32Array",
        Builtin::PakoObject => "pako",
        Builtin::ZlibObject => "zlib",
        Builtin::InflateZlib => "inflate",
        Builtin::InflateRaw => "inflateRaw",
        Builtin::InflateGzip => "ungzip",
        Builtin::TextDecoder => "TextDecoder",
        Builtin::TextEncoder => "TextEncoder",
        Builtin::BufferObject => "Buffer",
        Builtin::BufferFrom => "from",
        Builtin::ReflectObject => "Reflect",
        Builtin::ReflectGet => "get",
        Builtin::ReflectSet => "set",
        Builtin::ReflectHas => "has",
        Builtin::ReflectOwnKeys => "ownKeys",
        Builtin::ReflectDeleteProperty => "deleteProperty",
        Builtin::ReflectApply => "apply",
        Builtin::ReflectDefineProperty => "defineProperty",
        Builtin::ReflectGetOwnPropertyDescriptor => "getOwnPropertyDescriptor",
        Builtin::Proxy => "Proxy",
        Builtin::ArrayMethod(name) => name,
        Builtin::Function => "Function",
        Builtin::AsyncFunction => "AsyncFunction",
        Builtin::GeneratorFunction => "GeneratorFunction",
        Builtin::AsyncGeneratorFunction => "AsyncGeneratorFunction",
        Builtin::Eval => "eval",
    })
}

pub(crate) const SYMBOL_TO_PRIMITIVE_KEY: &str = "@@toPrimitive";

#[derive(Debug)]
pub enum EvalError {
    /// The program used a construct outside the model. This is never catchable:
    /// running the `catch` branch would invent behaviour the input does not have.
    Unsupported(#[allow(dead_code)] String),
    Budget,
    Depth,
    /// An explicit `throw`, catchable by `try`.
    Thrown(Value),
    /// Static unpacker intercepted dynamic code passed to `eval` or `Function`.
    CapturedSource(String),
}

impl EvalError {
    fn unsupported(what: impl Into<String>) -> Self {
        Self::Unsupported(what.into())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Flow {
    Normal,
    Break(Option<String>),
    Continue(Option<String>),
    Return(Value),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DataViewData {
    pub bytes_id: usize,
    pub byte_offset: usize,
    pub byte_length: usize,
}

#[derive(Debug, Clone, Default)]
struct Scope {
    vars: BTreeMap<String, Value>,
    parent: Option<usize>,
    /// Function scopes own `var` bindings; block and loop scopes do not.
    function: bool,
    /// Dynamic `with (obj)` binding object for this scope frame.
    with_object: Option<Value>,
}

#[derive(Debug, Clone)]
pub(crate) struct Param<'a> {
    name: String,
    default: Option<&'a Expression<'a>>,
}

#[derive(Debug, Clone, Copy)]
enum Body<'a> {
    Block(&'a FunctionBody<'a>),
    Expression(&'a Expression<'a>),
}

#[derive(Debug, Clone)]
struct FunctionDef<'a> {
    params: Vec<Param<'a>>,
    rest: Option<String>,
    body: Body<'a>,
    env: usize,
    is_async: bool,
    is_generator: bool,
    /// Own properties assigned to the function object (`decoder.cache = ...`).
    props: BTreeMap<String, Value>,
}

/// Result of running the module's top-level initialisation.
#[derive(Clone, Debug, Default)]
pub struct Prelude {
    /// Span of a rotation prologue that was successfully evaluated.
    pub rotation: Option<Span>,
    /// A rotation-shaped prologue existed but could not be evaluated.
    pub rotation_failed: Option<Span>,
    /// Names of 0-arg prelude initializer functions that succeeded and committed
    /// during `run_nested_prelude`.
    pub executed_inits: BTreeSet<String>,
    /// Names of 0-arg prelude initializer functions whose trial execution failed
    /// and rolled back during `run_nested_prelude`.
    pub failed_inits: BTreeSet<String>,
}

/// Final string array produced by one rotation prologue.
///
/// A rewrite round builds a fresh machine, but the rotation starts from the
/// same accessor and array every round. Replaying the rotated array avoids
/// re-running the checksum loop, which decodes strings hundreds of times, once
/// per round. The loop body's text is not part of the identity: constant
/// folding rewrites its arithmetic between rounds without changing the result.
struct RotationCacheEntry {
    /// Name the prologue used to reach its array.
    accessor: String,
    /// Array contents before the loop, so two arrays with the same accessor
    /// name cannot share a result.
    initial: Vec<String>,
    /// Numeric checksum the loop rotates towards, as `f64` bits.
    checksum: u64,
    /// Array contents after the loop.
    rotated: Vec<String>,
}

/// Rotations in one process are few; the cap only stops an adversarial input
/// from retaining unbounded text across modules.
const ROTATION_CACHE_LIMIT: usize = 64;

thread_local! {
    static ROTATION_CACHE: RefCell<Vec<RotationCacheEntry>> = const { RefCell::new(Vec::new()) };
}

/// Mutations made while a fold candidate is evaluated on trial.
///
/// A trial lets the interpreter run a function whose static purity analysis
/// cannot prove that the selected path is harmless. Every mutation that could
/// outlive the call is recorded, so a rejected trial restores the machine
/// exactly and an accepted one keeps the state the call would have produced.
#[derive(Default)]
pub(crate) struct Trial {
    /// Root bindings written during the trial, with their previous values.
    bindings: BTreeMap<String, Value>,
    /// Root bindings the trial began with, used to attribute member writes to
    /// a binding whose privacy the caller proves.
    root_bindings: BTreeMap<String, Value>,
    /// First snapshot of each array, array property map, object, and function
    /// properties mutated by the trial.
    arrays: BTreeMap<usize, Vec<Value>>,
    array_props: BTreeMap<usize, IndexMap<String, Value>>, //low-k
    objects: BTreeMap<usize, IndexMap<String, Value>>,     //low-k
    object_getters: BTreeMap<usize, IndexMap<String, Value>>, //low-k
    bytes: BTreeMap<usize, Vec<u8>>,
    functions: BTreeMap<usize, BTreeMap<String, Value>>,
    /// Function count when the trial began. Functions allocated later cannot
    /// be observed outside the call unless the call stores them somewhere,
    /// and that store is itself recorded.
    functions_len: usize,
    /// Array and object arena lengths when the trial began. Arenas only grow,
    /// so an id at or above the boundary was created by this trial. Values the
    /// prelude created are shared with the root environment and cannot be
    /// treated as private just because the model allocated them.
    arrays_len: usize,
    objects_len: usize,
    bytes_len: usize,
    unknowns_len: usize,
}

pub struct Machine<'a> {
    scopes: Vec<Scope>,
    arrays: Vec<Vec<Value>>,
    /// Non-index string properties on arrays. Custom decoder templates cache
    /// decoded strings on their captured `arguments` array under computed keys.
    array_props: Vec<IndexMap<String, Value>>, //low-k
    objects: Vec<IndexMap<String, Value>>, //low-k
    /// Getter functions installed by `Object.defineProperty`/`Reflect.defineProperty`.
    object_getters: Vec<IndexMap<String, Value>>, //low-k
    /// Byte buffers backing `Uint8Array` and related typed arrays.
    bytes: Vec<Vec<u8>>,
    /// Backing records for `new DataView(buffer, byteOffset, byteLength)`.
    dataviews: Vec<DataViewData>,
    /// Backing records for `new Proxy(target, handler)`.
    proxies: Vec<ProxyData>,
    /// Objects created by this evaluation. Their missing keys are real
    /// `undefined` values, because no code outside the model could have
    /// written to an object that did not exist before the evaluation.
    fresh_objects: BTreeSet<usize>,
    /// Arrays created by this evaluation. A missing element is a real
    /// `undefined`, for the same reason as a fresh object's missing key.
    fresh_arrays: BTreeSet<usize>,
    functions: Vec<FunctionDef<'a>>,
    strings: Vec<String>,
    /// Symbolic metadata arena backing [`Value::Unknown`].
    unknowns: Vec<SymbolicHint>,
    /// Cached string arena indices for single ASCII bytes (`0..128`) plus the
    /// empty string, avoiding millions of 1-byte allocations in decoder loops.
    ascii_chars: [Option<usize>; 128],
    empty_string: Option<usize>,
    /// Arena that owns dynamic `Function`/`eval` sources. When present, those
    /// sources are parsed into the module arena and freed with it; otherwise
    /// (unit tests) the legacy leak path is bounded by [`MAX_DYNAMIC_TOTAL`].
    allocator: Option<&'a Allocator>,
    /// Bytes of dynamic source parsed by this machine. Counting bytes rather
    /// than sources keeps a stream of tiny bodies useful while still bounding
    /// total arena growth.
    dynamic_bytes: usize,
    /// When enabled by `unpack.rs`, `eval(s)` and dynamic `Function(s)()` sinks
    /// return `EvalError::CapturedSource(s)` instead of executing host code.
    capture_sink: bool,
    /// Maps zero-arg dynamic `Function` ids back to their source body string.
    dynamic_fn_sources: BTreeMap<usize, String>,
    /// Cached empty no-op function id for fast `Function("debugger")` calls.
    noop_function: Option<usize>,
    steps: u64,
    depth: usize,
    /// Active trial fold, if any. See [`Machine::begin_trial`].
    trial: Option<Trial>,
    /// Active rotation cycle bound: remaining `.shift()` calls allowed during
    /// `eval_rotation`. A cyclic shift of an N-element array has at most N
    /// distinct states; exceeding the bound proves the loop cannot converge,
    /// aborting in milliseconds instead of burning the full 64M-step budget.
    rotation_guard: Option<usize>,
    /// Whether `run_prelude` has populated this machine's root scope. Shared
    /// machines pass this state between passes so the prelude runs once.
    pub(crate) prelude_run: bool,
}

impl<'a> Machine<'a> {
    pub fn new() -> Self {
        let mut machine = Self {
            scopes: vec![Scope {
                function: true,
                ..Scope::default()
            }],
            arrays: Vec::new(),
            array_props: Vec::new(),
            objects: Vec::new(),
            object_getters: Vec::new(),
            bytes: Vec::new(),
            dataviews: Vec::new(),
            proxies: Vec::new(),
            fresh_objects: BTreeSet::new(),
            fresh_arrays: BTreeSet::new(),
            functions: Vec::new(),
            strings: Vec::new(),
            unknowns: Vec::new(),
            ascii_chars: [None; 128],
            empty_string: None,
            allocator: None,
            dynamic_bytes: 0,
            capture_sink: false,
            dynamic_fn_sources: BTreeMap::new(),
            noop_function: None,
            steps: MAX_STEPS,
            depth: 0,
            trial: None,
            rotation_guard: None,
            prelude_run: false,
        };
        for (name, builtin) in [
            ("parseInt", Builtin::ParseInt),
            ("parseFloat", Builtin::ParseFloat),
            ("isNaN", Builtin::IsNaN),
            ("isFinite", Builtin::IsFinite),
            ("Number", Builtin::Number),
            ("String", Builtin::String),
            ("Boolean", Builtin::Boolean),
            ("atob", Builtin::AtoB),
            ("btoa", Builtin::BtoA),
            ("decodeURIComponent", Builtin::DecodeUri),
            ("encodeURIComponent", Builtin::EncodeUri),
            ("unescape", Builtin::Unescape),
            ("escape", Builtin::Escape),
            ("Math", Builtin::MathObject),
            ("Array", Builtin::ArrayObject),
            ("Object", Builtin::ObjectObject),
            ("JSON", Builtin::JsonObject),
            ("RegExp", Builtin::RegExpCreate),
            ("BigInt", Builtin::BigInt),
            ("ArrayBuffer", Builtin::ArrayBuffer),
            ("DataView", Builtin::DataView),
            ("Uint8Array", Builtin::Uint8Array),
            ("Uint16Array", Builtin::Uint16Array),
            ("Int32Array", Builtin::Int32Array),
            ("Uint32Array", Builtin::Uint32Array),
            ("pako", Builtin::PakoObject),
            ("zlib", Builtin::ZlibObject),
            ("TextDecoder", Builtin::TextDecoder),
            ("TextEncoder", Builtin::TextEncoder),
            ("Buffer", Builtin::BufferObject),
            ("Reflect", Builtin::ReflectObject),
            ("Proxy", Builtin::Proxy),
            ("Symbol", Builtin::SymbolObject),
            ("crypto", Builtin::CryptoObject),
            ("Function", Builtin::Function),
            ("eval", Builtin::Eval),
        ] {
            machine.define(0, name, Value::Builtin(builtin));
        }
        machine.define(0, "undefined", Value::Undefined);
        machine.define(0, "NaN", Value::Num(f64::NAN));
        machine.define(0, "Infinity", Value::Num(f64::INFINITY));
        // `globalThis` is present in browsers, workers, and Node. Populate its
        // modelled builtins so `globalThis.JSON.stringify(...)`,
        // `globalThis.Array.prototype.slice.call(...)`, and `globalThis.atob(...)`
        // resolve identically to bare globals, while unknown host keys refuse
        // to fold rather than guessing `undefined`.
        let mut global_props = IndexMap::new(); //low-k
        for (name, val) in &machine.scopes[0].vars {
            global_props.insert(name.clone(), *val);
        }
        machine.objects.push(global_props);
        machine.object_getters.push(IndexMap::new()); //low-k
        machine.fresh_objects.remove(&0);
        if let Some(map) = machine.objects.get_mut(0) {
            map.insert("globalThis".to_owned(), Value::Object(0));
        }
        machine.define(0, "globalThis", Value::Object(0));
        machine
    }

    /// Creates a machine that parses dynamic `Function`/`eval` sources into
    /// the module arena instead of leaking one allocator per source.
    pub fn with_allocator(allocator: &'a Allocator) -> Self {
        let mut machine = Self::new();
        machine.allocator = Some(allocator);
        machine
    }

    // -- arenas ------------------------------------------------------------

    /// Interns a string for a caller that resolved a constant statically.
    ///
    /// The prelude cannot execute every assignment a bundle uses to set up its
    /// constant table, so the folder supplies values from the syntax instead.
    /// Returning `None` keeps an oversized string out of the arena rather than
    /// failing a fold with an evaluator error.
    pub fn intern_string(&mut self, text: &str) -> Option<Value> {
        self.intern(text).ok()
    }

    /// Installs a root binding whose value the folder resolved statically.
    ///
    /// Bundles often declare a constants block in one wrapper IIFE and assign
    /// it in a sibling function the prelude cannot execute. Without the value,
    /// a decoder that reads the constant would evaluate against a fabricated
    /// `undefined` and fold to the wrong result.
    pub fn define_global(&mut self, name: &str, value: Value) {
        self.define(0, name, value);
    }

    fn intern(&mut self, text: &str) -> Result<Value, EvalError> {
        if text.is_empty() {
            let id = match self.empty_string {
                Some(id) => id,
                None => {
                    let id = self.strings.len();
                    self.strings.push(String::new());
                    self.empty_string = Some(id);
                    id
                }
            };
            return Ok(Value::Str(id));
        }
        if text.len() == 1 {
            let byte = text.as_bytes()[0];
            if byte < 128 {
                return Ok(self.intern_ascii_byte(byte));
            }
        }
        if text.len() > MAX_STRING {
            return Err(EvalError::Budget);
        }
        self.strings.push(text.to_owned());
        Ok(Value::Str(self.strings.len() - 1))
    }

    pub(crate) fn intern_ascii_byte(&mut self, byte: u8) -> Value {
        debug_assert!(byte < 128);
        let slot = &mut self.ascii_chars[byte as usize];
        let id = match *slot {
            Some(id) => id,
            None => {
                let id = self.strings.len();
                self.strings.push(String::from(byte as char));
                *slot = Some(id);
                id
            }
        };
        Value::Str(id)
    }

    fn array_of(&mut self, values: Vec<Value>) -> Result<Value, EvalError> {
        if values.len() > MAX_ARRAY {
            return Err(EvalError::Budget);
        }
        self.arrays.push(values);
        self.array_props.push(IndexMap::new()); //low-k
        let id = self.arrays.len() - 1;
        self.fresh_arrays.insert(id);
        Ok(Value::Array(id))
    }

    fn object_of(&mut self, values: IndexMap<String, Value>) -> Value {
        //low-k
        self.objects.push(values);
        self.object_getters.push(IndexMap::new()); //low-k
        let id = self.objects.len() - 1;
        self.fresh_objects.insert(id);
        Value::Object(id)
    }

    fn bytes_of(&mut self, data: Vec<u8>) -> Result<Value, EvalError> {
        if data.len() > MAX_ARRAY {
            return Err(EvalError::Budget);
        }
        self.bytes.push(data);
        Ok(Value::Bytes(self.bytes.len() - 1))
    }

    pub(crate) fn array_slice(&self, id: usize) -> Option<&[Value]> {
        self.arrays.get(id).map(Vec::as_slice)
    }

    pub(crate) fn bytes_slice(&self, id: usize) -> Option<&[u8]> {
        self.bytes.get(id).map(Vec::as_slice)
    }

    pub(crate) fn make_unknown(&mut self, hint: SymbolicHint) -> Value {
        let id = self.unknowns.len();
        self.unknowns.push(hint);
        Value::Unknown(id)
    }

    #[must_use]
    pub fn is_unknown(value: Value) -> bool {
        matches!(value, Value::Unknown(_))
    }

    #[allow(dead_code)]
    pub(crate) fn unknown_hint(&self, id: usize) -> Option<&SymbolicHint> {
        self.unknowns.get(id)
    }

    pub fn set_capture_sink(&mut self, enabled: bool) {
        self.capture_sink = enabled;
    }

    pub fn set_step_budget(&mut self, steps: u64) {
        self.steps = steps;
    }

    pub fn eval_statement_capture(
        &mut self,
        statement: &'a Statement<'a>,
    ) -> Result<(), EvalError> {
        if let Statement::ExpressionStatement(es) = statement
            && let Some(call) = prelude::as_call(&es.expression)
            && self.is_rotation(call)
        {
            return self.eval_rotation(call);
        }
        self.exec_statement(statement, 0).map(|_| ())
    }

    pub fn hoist_program(&mut self, program: &'a Program<'a>) -> Result<(), EvalError> {
        self.hoist(&program.body, 0)
    }

    pub fn read_named_public(&mut self, object: Value, name: &str) -> Result<Value, EvalError> {
        self.read_named(object, name)
    }

    // -- scopes ------------------------------------------------------------

    fn push_scope(&mut self, parent: Option<usize>) -> usize {
        self.push_scope_kind(parent, false)
    }

    fn push_function_scope(&mut self, parent: Option<usize>) -> usize {
        self.push_scope_kind(parent, true)
    }

    /// Current value of a root binding, for a caller that shadows it briefly.
    pub(crate) fn take_global(&mut self, name: &str) -> Option<Value> {
        self.scopes[0].vars.get(name).copied()
    }

    /// Removes a root binding so a later read fails instead of seeing a value
    /// that no longer holds.
    pub(crate) fn remove_global(&mut self, name: &str) {
        self.scopes[0].vars.remove(name);
    }

    fn push_scope_kind(&mut self, parent: Option<usize>, function: bool) -> usize {
        self.scopes.push(Scope {
            vars: BTreeMap::new(),
            parent,
            function,
            with_object: None,
        });
        self.scopes.len() - 1
    }

    pub(crate) fn push_with_scope(&mut self, parent: usize, object: Value) -> usize {
        self.scopes.push(Scope {
            vars: BTreeMap::new(),
            parent: Some(parent),
            function: false,
            with_object: Some(object),
        });
        self.scopes.len() - 1
    }

    pub(crate) fn has_with_property(
        &mut self,
        object: Value,
        name: &str,
    ) -> Result<bool, EvalError> {
        match object {
            Value::Proxy(id) => {
                let Some(proxy) = self.proxies.get(id).copied() else {
                    return Err(EvalError::unsupported("unknown proxy"));
                };
                if let Some(trap) = proxy.has {
                    let key_val = self.intern(name)?;
                    let result = self.call_value(trap, vec![proxy.target, key_val])?;
                    return self.try_truthy(result);
                }
                self.has_with_property(proxy.target, name)
            }
            Value::Object(id) => Ok(self.objects.get(id).is_some_and(|m| m.contains_key(name))
                || self
                    .object_getters
                    .get(id)
                    .is_some_and(|g| g.contains_key(name))),
            Value::Array(id) => Ok(name == "length"
                || parse_index(name)
                    .is_some_and(|idx| self.arrays.get(id).is_some_and(|v| idx < v.len()))
                || self
                    .array_props
                    .get(id)
                    .is_some_and(|p| p.contains_key(name))),
            Value::Function(id) => Ok(self
                .functions
                .get(id)
                .is_some_and(|f| f.props.contains_key(name))),
            _ => Ok(false),
        }
    }

    pub(crate) fn resolve_ident(
        &mut self,
        env: usize,
        name: &str,
    ) -> Result<Option<Value>, EvalError> {
        let mut current = Some(env);
        while let Some(scope) = current {
            if let Some(with_obj) = self.scopes[scope].with_object
                && self.has_with_property(with_obj, name)?
            {
                return self.read_named(with_obj, name).map(Some);
            }
            if let Some(value) = self.scopes[scope].vars.get(name) {
                return Ok(Some(*value));
            }
            current = self.scopes[scope].parent;
        }
        Ok(None)
    }

    pub(crate) fn assign_ident(
        &mut self,
        env: usize,
        name: &str,
        value: Value,
    ) -> Result<bool, EvalError> {
        let mut current = Some(env);
        while let Some(scope) = current {
            if let Some(with_obj) = self.scopes[scope].with_object
                && self.has_with_property(with_obj, name)?
            {
                self.write_named(with_obj, name, value)?;
                return Ok(true);
            }
            if let Some(slot) = self.scopes[scope].vars.get_mut(name) {
                let previous = *slot;
                *slot = value;
                if scope == 0
                    && let Some(trial) = &mut self.trial
                {
                    trial.bindings.entry(name.to_owned()).or_insert(previous);
                }
                return Ok(true);
            }
            current = self.scopes[scope].parent;
        }
        Ok(false)
    }

    pub(crate) fn make_resolved_promise(&mut self, value: Value) -> Value {
        let mut map = IndexMap::new();
        map.insert("__promise_value__".to_owned(), value);
        self.object_of(map)
    }

    /// Returns the scope that owns `var` declarations made from `env`.
    fn var_scope(&self, env: usize) -> usize {
        let mut current = env;
        loop {
            if self.scopes[current].function {
                return current;
            }
            match self.scopes[current].parent {
                Some(parent) => current = parent,
                None => return env,
            }
        }
    }

    pub(crate) fn define(&mut self, env: usize, name: &str, value: Value) {
        if let Some(slot) = self.scopes[env].vars.get_mut(name) {
            *slot = value;
            return;
        }
        self.scopes[env].vars.insert(name.to_owned(), value);
    }

    pub(crate) fn push_eval_scope(&mut self, parent: usize) -> usize {
        self.push_scope(Some(parent))
    }

    pub(crate) fn snapshot_scope(&self, env: usize) -> BTreeMap<String, Value> {
        self.scopes[env].vars.clone()
    }

    pub(crate) fn restore_scope(&mut self, env: usize, snapshot: BTreeMap<String, Value>) {
        self.scopes[env].vars = snapshot;
    }

    /// Removes a binding whose value the machine could not model.
    ///
    /// Leaving a fabricated `undefined` behind would let a later read look like
    /// a real value, so the name must fail to resolve instead.
    fn undefine(&mut self, env: usize, name: &str) {
        self.scopes[env].vars.remove(name);
    }

    pub fn lookup(&self, env: usize, name: &str) -> Option<Value> {
        let mut current = Some(env);
        while let Some(scope) = current {
            if let Some(value) = self.scopes[scope].vars.get(name) {
                return Some(*value);
            }
            current = self.scopes[scope].parent;
        }
        None
    }

    fn lookup_local(&self, env: usize, name: &str) -> Option<Value> {
        self.scopes[env].vars.get(name).copied()
    }

    // -- budget ------------------------------------------------------------

    fn tick(&mut self) -> Result<(), EvalError> {
        if self.steps == 0 {
            return Err(EvalError::Budget);
        }
        self.steps -= 1;
        Ok(())
    }
}

mod builtins;
mod convert;
mod crypto;
mod exec;
mod expr;
mod members;
mod methods;
mod numeric;
mod prelude;
mod trial;

#[cfg(test)]
mod tests;

pub(crate) use numeric::*;
pub use prelude::*;
