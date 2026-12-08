use crate::extract::esm::lift_cjs_esmodule;
use crate::profiles::ProfileSet;
use crate::transform::{run, run_with_profiles};

#[test]
fn recovers_optional_chaining_temp_and_pure_chains() {
    let source = r#"
var _a;
const x = (_a = user) === null || _a === void 0 ? void 0 : _a.name;
const y = t.profile == null ? void 0 : t.profile.avatar;
const z = a == null ? void 0 : a[k];
const w = cb == null ? void 0 : cb(1, 2);
"#;
    let out = run(source, true, true);
    assert!(out.code.contains("user?.name"), "{}", out.code);
    assert!(out.code.contains("t.profile?.avatar"), "{}", out.code);
    assert!(out.code.contains("a?.[k]"), "{}", out.code);
    assert!(out.code.contains("cb?.(1, 2)"), "{}", out.code);
}

#[test]
fn recovers_nullish_coalescing_and_parens() {
    let source = r#"
var _a;
const x = (_a = cfg.port) !== null && _a !== void 0 ? _a : 8080;
const y = null != t.name ? t.name : "anonymous";
const z = (a || b) !== null && (a || b) !== void 0 ? a || b : "fallback";
"#;
    let out = run(source, true, true);
    assert!(out.code.contains("cfg.port ?? 8080"), "{}", out.code);
    assert!(out.code.contains("t.name ?? \"anonymous\""), "{}", out.code);
    assert!(
        out.code.contains("??") && out.code.contains("\"fallback\""),
        "{}",
        out.code
    );
}

#[test]
fn recovers_spread_template_and_default_rest_params() {
    let source = r#"
const obj = Object.assign({}, base, { a: 1 });
const ext = _extends({}, extra, { ok: true });
const arr = [].concat(_toConsumableArray(items), [1, 2]);
const msg = "hello ".concat(name, "!");
function greet(a, b) {
    var x = arguments.length > 0 && arguments[0] !== undefined ? arguments[0] : "hi";
    for (var _len = arguments.length, rest = new Array(_len > 2 ? _len - 2 : 0), _key = 2; _key < _len; _key++) {
        rest[_key - 2] = arguments[_key];
    }
    return x + rest.length;
}
"#;
    let out = run(source, true, true);
    assert!(out.code.contains("{ ...base, a: 1 }"), "{}", out.code);
    assert!(out.code.contains("{ ...extra, ok: true }"), "{}", out.code);
    assert!(out.code.contains("[...items, 1, 2]"), "{}", out.code);
    assert!(out.code.contains("`hello ${name}!`"), "{}", out.code);
    assert!(out.code.contains("...rest"), "{}", out.code);
}

#[test]
fn recovers_babel_and_ts_classes() {
    let babel = r#"
function _inherits(sub, sup) { sub.prototype = Object.create(sup.prototype); }
function _classCallCheck(a, b) {}
function _createClass(c, p) {}
var Animal = (function (_Base) {
    _inherits(Animal, _Base);
    function Animal(name) {
        var _this;
        _classCallCheck(this, Animal);
        _this = _super.call(this, name);
        _this.name = name;
        return _this;
    }
    _createClass(Animal, [{
        key: "speak",
        value: function speak() { return this.name; }
    }], [{
        key: "kind",
        value: function kind() { return "animal"; }
    }]);
    return Animal;
})(Base);
"#;
    let out = run(babel, true, true);
    assert!(
        out.code.contains("class Animal extends Base"),
        "{}",
        out.code
    );
    assert!(out.code.contains("constructor(name)"), "{}", out.code);
    assert!(out.code.contains("super(name);"), "{}", out.code);
    assert!(out.code.contains("speak()"), "{}", out.code);
    assert!(out.code.contains("static kind()"), "{}", out.code);

    let ts = r#"
function __extends(d, b) {}
var Greeter = (function (_super) {
    __extends(Greeter, _super);
    function Greeter(msg) {
        return _super.call(this, msg) || this;
    }
    Greeter.prototype.hi = function () { return "hi"; };
    return Greeter;
})(BaseGreeter);
"#;
    let ts_out = run(ts, true, true);
    assert!(
        ts_out.code.contains("class Greeter extends BaseGreeter"),
        "{}",
        ts_out.code
    );
    assert!(ts_out.code.contains("hi()"), "{}", ts_out.code);
}

#[test]
fn recovers_async_await_from_babel_regenerator_and_ts_awaiter() {
    let regenerator = r#"
function _asyncToGenerator(fn) { return function () { return Promise.resolve(fn.apply(this, arguments)); }; }
const load = (function () {
    var _ref = _asyncToGenerator(regeneratorRuntime.mark(function _callee(id) {
        var res;
        return regeneratorRuntime.wrap(function _callee$(_context) {
            while (1) switch (_context.prev = _context.next) {
                case 0:
                    _context.next = 2;
                    return api.get(id);
                case 2:
                    res = _context.sent;
                    return _context.abrupt("return", res);
                case 4:
                case "end":
                    return _context.stop();
            }
        }, _callee);
    }));
    return function (_x) { return _ref.apply(this, arguments); };
})();
console.log(load(1));
"#;
    let reg_out = run(regenerator, true, true);
    assert!(reg_out.code.contains("async function"), "{}", reg_out.code);
    assert!(
        reg_out.code.contains("await api.get(id)"),
        "{}",
        reg_out.code
    );
    assert!(reg_out.code.contains("return res;"), "{}", reg_out.code);

    let ts = r#"
function fetchUser(id) {
    return __awaiter(this, void 0, void 0, function () {
        var user;
        return __generator(this, function (_a) {
            switch (_a.label) {
                case 0: return [4 /*yield*/, api.load(id)];
                case 1:
                    user = _a.sent();
                    return [2 /*return*/, user.name];
            }
        });
    });
}
"#;
    let ts_out = run(ts, true, true);
    assert!(
        ts_out.code.contains("async function fetchUser(id)"),
        "{}",
        ts_out.code
    );
    assert!(
        ts_out.code.contains("await api.load(id)"),
        "{}",
        ts_out.code
    );
    assert!(ts_out.code.contains("return user.name;"), "{}", ts_out.code);
}

#[test]
fn recovers_jsx_only_under_react_profile_and_never_touches_dom_create_element() {
    let src = r#"
const view = React.createElement(
    Card,
    { title: "Hello", active: true, count: n },
    React.createElement(Fragment, null, React.createElement("span", { className: "x" }, label))
);
const el = document.createElement("div");
const custom = document.createElement("my-card", { is: "custom-card" });
const auto = _jsxs("ul", { className: "list", children: [_jsx("li", { children: "one" })] });
"#;
    let react_out = run_with_profiles(src, true, true, false, ProfileSet::all());
    assert!(
        react_out
            .code
            .contains("<Card title=\"Hello\" active count={n}>"),
        "{}",
        react_out.code
    );
    assert!(
        react_out
            .code
            .contains("<><span className=\"x\">{label}</span></>"),
        "{}",
        react_out.code
    );
    assert!(
        react_out
            .code
            .contains("<ul className=\"list\"><li>one</li></ul>"),
        "{}",
        react_out.code
    );
    assert!(
        react_out.code.contains("document.createElement(\"div\")"),
        "{}",
        react_out.code
    );
    assert!(
        react_out
            .code
            .contains("document.createElement(\"my-card\", { is: \"custom-card\" })"),
        "{}",
        react_out.code
    );

    let generic_out = run_with_profiles(src, true, true, false, ProfileSet::generic());
    assert!(
        generic_out.code.contains("React.createElement("),
        "{}",
        generic_out.code
    );
    assert!(generic_out.code.contains("_jsxs("), "{}", generic_out.code);
}

#[test]
fn wakaru_readme_example_recovers_idiomatic_esm_async_optional_nullish() {
    let wakaru_input = r#"
"use strict";Object.defineProperty(exports,"__esModule",{value:!0}),exports.loadProfile=void 0;
var _api=_interopRequireDefault(require("./api"));
function _interopRequireDefault(e){return e&&e.__esModule?e:{default:e}}
function _asyncToGenerator(e){return function(){var t=this,r=arguments;return new Promise(function(n,o){var a=e.apply(t,r);function i(e){c(a,n,o,i,u,"next",e)}function u(e){c(a,n,o,i,u,"throw",e)}i(void 0)})}}
function c(e,t,r,n,o,a,i){try{var u=e[a](i),c=u.value}catch(e){return void r(e)}u.done?t(c):Promise.resolve(c).then(n,o)}
var loadProfile=function(){var e=_asyncToGenerator(function*(e){var t=yield _api.default.fetchUser(e),r=null!=t.name?t.name:"anonymous";return{name:r,avatar:null==t.profile?void 0:t.profile.avatar}});return function(t){return e.apply(this,arguments)}}();exports.loadProfile=loadProfile;
"#;
    let out = run(wakaru_input, true, true);
    let lifted = lift_cjs_esmodule(&out.code);
    assert!(lifted.contains("import _api from \"./api\""), "{lifted}");
    assert!(lifted.contains("async"), "{lifted}");
    assert!(lifted.contains("await _api."), "{lifted}");
    assert!(lifted.contains("?? \"anonymous\""), "{lifted}");
    assert!(lifted.contains("?.avatar"), "{lifted}");
    assert!(!lifted.contains("function _asyncToGenerator"), "{lifted}");
    assert!(
        !lifted.contains("function _interopRequireDefault"),
        "{lifted}"
    );
}

#[test]
fn recovers_typescript_enum_iife() {
    let ts_enum = r#"
var Color;
(function (Color) {
    Color[Color["Red"] = 0] = "Red";
    Color[Color["Green"] = 1] = "Green";
    Color["Custom"] = "custom";
})(Color || (Color = {}));
console.log(Color.Red, Color[1], Color.Custom);
"#;
    let out = run(ts_enum, true, true);
    assert!(out.code.contains("Object.freeze("), "{}", out.code);
    assert!(out.code.contains("Red: 0"), "{}", out.code);
    assert!(out.code.contains("0: \"Red\""), "{}", out.code);
    assert!(out.code.contains("Custom: \"custom\""), "{}", out.code);
}

#[test]
fn lifts_typescript_generator_with_try_catch_finally() {
    let ts_try = r#"
function runTask(x) {
    return __awaiter(this, void 0, void 0, function () {
        var res, e_1;
        return __generator(this, function (_a) {
            switch (_a.label) {
                case 0:
                    _a.trys.push([0, 2, 3, 4]);
                    return [4 /*yield*/, fetchItem(x)];
                case 1:
                    res = _a.sent();
                    return [3 /*break*/, 4];
                case 2:
                    e_1 = _a.sent();
                    logErr(e_1);
                    return [3 /*break*/, 4];
                case 3:
                    cleanup();
                    return [7 /*endfinally*/];
                case 4:
                    return [2 /*return*/, res];
            }
        });
    });
}
"#;
    let out = run(ts_try, true, true);
    assert!(
        out.code.contains("async function runTask(x)"),
        "{}",
        out.code
    );
    assert!(out.code.contains("try {"), "{}", out.code);
    assert!(out.code.contains("catch (e_1)"), "{}", out.code);
    assert!(out.code.contains("finally {"), "{}", out.code);
    assert!(out.code.contains("await fetchItem(x)"), "{}", out.code);
    assert!(!out.code.contains("__generator"), "{}", out.code);
}

#[test]
fn prunes_dead_ts_awaiter_and_generator_helpers_after_lifting() {
    let ts = r#"
var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
    return new (P || (P = Promise))(function (resolve, reject) {
        function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e); } }
        function rejected(value) { try { step(generator["throw"](value)); } catch (e) { reject(e); } }
        function step(result) { result.done ? resolve(result.value) : Promise.resolve(result.value).then(fulfilled, rejected); }
        step((generator = generator.apply(thisArg, _arguments || [])).next());
    });
};
var __generator = (this && this.__generator) || function (thisArg, body) {
    var _ = { label: 0, sent: function () { if (t[0] & 1) throw t[1]; return t[1]; }, trys: [], ops: [] }, f, y, t, g;
    return g = { next: verb(0), "throw": verb(1), "return": verb(2) }, g;
    function verb(n) { return function (v) { return step([n, v]); }; }
    function step(op) { return { value: void 0, done: true }; }
};
function loadValue(flag) {
    return __awaiter(this, void 0, void 0, function () {
        var base;
        return __generator(this, function (_a) {
            switch (_a.label) {
                case 0: return [4 /*yield*/, Promise.resolve(21)];
                case 1:
                    base = _a.sent();
                    return [2 /*return*/, flag ? base * 2 : base];
            }
        });
    });
}
loadValue(true).then(function (v) { console.log("async=" + v); });
"#;
    let out = run(ts, true, true);
    assert!(
        out.code.contains("async function loadValue(flag)"),
        "{}",
        out.code
    );
    assert!(
        out.code.contains("await Promise.resolve(21)"),
        "{}",
        out.code
    );
    assert!(!out.code.contains("__awaiter"), "{}", out.code);
    assert!(!out.code.contains("__generator"), "{}", out.code);
}

#[test]
fn keeps_compiler_helper_when_still_referenced_or_exported() {
    let exported = r#"
export function __awaiter(thisArg, _arguments, P, generator) {
    return generator();
}
function loadValue() {
    return __awaiter(this, void 0, void 0, function () {
        return __generator(this, function (_a) {
            switch (_a.label) {
                case 0: return [4 /*yield*/, Promise.resolve(21)];
                case 1: return [2 /*return*/, _a.sent()];
            }
        });
    });
}
var __generator = function (thisArg, body) { return body; };
"#;
    let exported_out = run(exported, true, true);
    assert!(
        exported_out.code.contains("export function __awaiter"),
        "{}",
        exported_out.code
    );
    assert!(
        !exported_out.code.contains("var __generator"),
        "{}",
        exported_out.code
    );

    let still_called = r#"
var __awaiter = function (thisArg, _arguments, P, generator) { return generator; };
console.log(__awaiter(this, void 0, void 0, externalGen));
function greet() {
    var x = arguments.length > 0 && arguments[0] !== undefined ? arguments[0] : "hi";
    return x;
}
"#;
    let called_out = run(still_called, true, true);
    assert!(
        called_out.code.contains("var __awaiter"),
        "{}",
        called_out.code
    );

    let untouched = r#"
var __awaiter = (this && this.__awaiter) || function (a, b, c, d) { return d; };
console.log("no untranspile");
"#;
    let untouched_out = run(untouched, true, true);
    assert!(
        untouched_out.code.contains("var __awaiter"),
        "{}",
        untouched_out.code
    );
}
