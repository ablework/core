//! Reduced-product static abstract domain for JavaScript expressions:
//! `JsTypeBitset × Tnum × IntInterval × Congruence × StringDomain`.
//!
//! Used both by `passes::mba` / opaque-predicate pruning and by partial
//! evaluation (`eval::Value::Unknown`) to prove type, bitmask, range, parity,
//! congruence, and string-length properties in `O(N)` without invoking SMT.

use std::collections::BTreeSet;

use oxc_ast::ast::*;
use oxc_semantic::SymbolId;
use oxc_span::GetSpan;
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};
use prism::SyntaxUnit;

use crate::util::strip_parens;

const MAX_CONST_SET: usize = 8;

/// Coarse ECMAScript runtime type bitset.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct JsTypeBitset(pub u16);

impl JsTypeBitset {
    pub const EMPTY: Self = Self(0);
    pub const UNDEFINED: Self = Self(1 << 0);
    pub const NULL: Self = Self(1 << 1);
    pub const BOOL: Self = Self(1 << 2);
    pub const INT32: Self = Self(1 << 3);
    pub const FLOAT64: Self = Self(1 << 4);
    pub const STRING: Self = Self(1 << 5);
    pub const OBJECT: Self = Self(1 << 6);
    pub const FUNCTION: Self = Self(1 << 7);
    pub const ARRAY: Self = Self(1 << 8);
    pub const SYMBOL: Self = Self(1 << 9);
    pub const BIGINT: Self = Self(1 << 10);

    pub const NUMBER: Self = Self(Self::INT32.0 | Self::FLOAT64.0);
    pub const EXACT_INT: Self = Self(Self::INT32.0 | (1 << 11));
    pub const OBJECT_LIKE: Self = Self(Self::NULL.0 | Self::OBJECT.0 | Self::ARRAY.0);
    pub const ANY: Self = Self((1 << 11) - 1);

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[must_use]
    pub const fn is_int32(self) -> bool {
        !self.is_empty() && (self.0 & !Self::INT32.0) == 0
    }

    #[must_use]
    pub const fn is_exact_int(self) -> bool {
        !self.is_empty() && (self.0 & !(Self::INT32.0 | Self::EXACT_INT.0)) == 0
    }

    #[must_use]
    pub const fn typeof_str(self) -> Option<&'static str> {
        if self.is_empty() {
            return None;
        }
        if (self.0 & !Self::UNDEFINED.0) == 0 {
            return Some("undefined");
        }
        if (self.0 & !Self::BOOL.0) == 0 {
            return Some("boolean");
        }
        if (self.0 & !Self::STRING.0) == 0 {
            return Some("string");
        }
        if (self.0 & !(Self::NUMBER.0 | Self::EXACT_INT.0)) == 0 {
            return Some("number");
        }
        if (self.0 & !Self::SYMBOL.0) == 0 {
            return Some("symbol");
        }
        if (self.0 & !Self::BIGINT.0) == 0 {
            return Some("bigint");
        }
        if (self.0 & !Self::FUNCTION.0) == 0 {
            return Some("function");
        }
        if (self.0 & !Self::OBJECT_LIKE.0) == 0 {
            return Some("object");
        }
        None
    }
}

/// Tristate bit domain (`value & mask == 0`):
/// bit `i` of `mask == 0` => bit `i` of `value` is known exact;
/// bit `i` of `mask == 1` => bit `i` is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tnum {
    pub value: u32,
    pub mask: u32,
}

impl Tnum {
    #[must_use]
    pub const fn from_const(c: u32) -> Self {
        Self { value: c, mask: 0 }
    }

    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            value: 0,
            mask: u32::MAX,
        }
    }

    #[must_use]
    pub const fn normalized(self) -> Self {
        Self {
            value: self.value & !self.mask,
            mask: self.mask,
        }
    }

    #[must_use]
    pub const fn is_const(self) -> Option<u32> {
        if self.mask == 0 {
            Some(self.value)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn is_nonneg_i32(self) -> bool {
        ((self.value | self.mask) & 0x8000_0000) == 0
    }

    #[must_use]
    pub const fn is_nonzero_i32(self) -> bool {
        self.value != 0
    }

    #[must_use]
    pub const fn is_even(self) -> Option<bool> {
        if (self.mask & 1) == 0 {
            Some((self.value & 1) == 0)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        let diff = (self.value ^ other.value) | self.mask | other.mask;
        Self {
            value: self.value & !diff,
            mask: diff,
        }
    }

    #[must_use]
    pub const fn bitnot(self) -> Self {
        Self {
            value: (!self.value) & !self.mask,
            mask: self.mask,
        }
    }

    #[must_use]
    pub const fn bitand(self, other: Self) -> Self {
        let alpha = self.value | self.mask;
        let beta = other.value | other.mask;
        let known_ones = self.value & other.value;
        Self {
            value: known_ones,
            mask: (alpha & beta) & !known_ones,
        }
    }

    #[must_use]
    pub const fn bitor(self, other: Self) -> Self {
        let known_ones = self.value | other.value;
        let unknown = (self.mask | other.mask) & !known_ones;
        Self {
            value: known_ones,
            mask: unknown,
        }
    }

    #[must_use]
    pub const fn bitxor(self, other: Self) -> Self {
        let mask = self.mask | other.mask;
        Self {
            value: (self.value ^ other.value) & !mask,
            mask,
        }
    }

    #[must_use]
    pub const fn shl_const(self, shift: u32) -> Self {
        let s = shift & 0x1f;
        Self {
            value: self.value.wrapping_shl(s),
            mask: self.mask.wrapping_shl(s),
        }
        .normalized()
    }

    #[must_use]
    pub const fn ushr_const(self, shift: u32) -> Self {
        let s = shift & 0x1f;
        Self {
            value: self.value.wrapping_shr(s),
            mask: self.mask.wrapping_shr(s),
        }
        .normalized()
    }

    #[must_use]
    pub const fn shr_const(self, shift: u32) -> Self {
        let s = shift & 0x1f;
        Self {
            value: ((self.value as i32).wrapping_shr(s)) as u32,
            mask: ((self.mask as i32).wrapping_shr(s)) as u32,
        }
        .normalized()
    }

    #[must_use]
    pub const fn add(self, other: Self) -> Self {
        let sm = self.mask.wrapping_add(other.mask);
        let sv = self.value.wrapping_add(other.value);
        let sigma = sm.wrapping_add(sv);
        let chi = sigma ^ sv;
        let mu = chi | self.mask | other.mask;
        Self {
            value: sv & !mu,
            mask: mu,
        }
    }

    #[must_use]
    pub const fn sub(self, other: Self) -> Self {
        let dv = self.value.wrapping_sub(other.value);
        let alpha = dv.wrapping_add(self.mask);
        let beta = dv.wrapping_sub(other.mask);
        let xi = alpha ^ beta;
        let mu = xi | self.mask | other.mask;
        Self {
            value: dv & !mu,
            mask: mu,
        }
    }

    #[must_use]
    pub fn mul(self, other: Self) -> Self {
        let mut a = self;
        let mut b = other;
        let mut acc_v = Self::from_const(0);
        let mut acc_m = Self::from_const(0);
        while a.value != 0 || a.mask != 0 {
            if (a.value & 1) != 0 {
                acc_v = acc_v.add(Self {
                    value: b.value,
                    mask: 0,
                });
            }
            if ((a.mask & 1) != 0) && (b.value != 0 || b.mask != 0) {
                acc_m = acc_m.add(Self {
                    value: 0,
                    mask: b.value | b.mask,
                });
            }
            a.value >>= 1;
            a.mask >>= 1;
            b.value = b.value.wrapping_shl(1);
            b.mask = b.mask.wrapping_shl(1);
        }
        acc_v.add(acc_m)
    }
}

/// Signed integer interval `[lo, hi]` (with `lo <= hi`; `lo > hi` is bottom).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IntInterval {
    pub lo: i64,
    pub hi: i64,
}

impl IntInterval {
    #[must_use]
    pub const fn top() -> Self {
        Self {
            lo: i64::MIN / 4,
            hi: i64::MAX / 4,
        }
    }

    #[must_use]
    pub const fn int32_full() -> Self {
        Self {
            lo: i32::MIN as i64,
            hi: i32::MAX as i64,
        }
    }

    #[must_use]
    pub const fn from_const(c: i64) -> Self {
        Self { lo: c, hi: c }
    }

    #[must_use]
    pub const fn is_const(self) -> Option<i64> {
        if self.lo == self.hi {
            Some(self.lo)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        Self {
            lo: if self.lo < other.lo {
                self.lo
            } else {
                other.lo
            },
            hi: if self.hi > other.hi {
                self.hi
            } else {
                other.hi
            },
        }
    }

    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self {
            lo: if self.lo > other.lo {
                self.lo
            } else {
                other.lo
            },
            hi: if self.hi < other.hi {
                self.hi
            } else {
                other.hi
            },
        }
    }

    #[must_use]
    pub const fn add(self, other: Self) -> Self {
        Self {
            lo: self.lo.saturating_add(other.lo),
            hi: self.hi.saturating_add(other.hi),
        }
    }

    #[must_use]
    pub const fn sub(self, other: Self) -> Self {
        Self {
            lo: self.lo.saturating_sub(other.hi),
            hi: self.hi.saturating_sub(other.lo),
        }
    }

    #[must_use]
    pub const fn mul(self, other: Self) -> Self {
        let p1 = self.lo.saturating_mul(other.lo);
        let p2 = self.lo.saturating_mul(other.hi);
        let p3 = self.hi.saturating_mul(other.lo);
        let p4 = self.hi.saturating_mul(other.hi);
        let mut lo = p1;
        if p2 < lo {
            lo = p2;
        }
        if p3 < lo {
            lo = p3;
        }
        if p4 < lo {
            lo = p4;
        }
        let mut hi = p1;
        if p2 > hi {
            hi = p2;
        }
        if p3 > hi {
            hi = p3;
        }
        if p4 > hi {
            hi = p4;
        }
        Self { lo, hi }
    }

    #[must_use]
    pub const fn always_lt(self, other: Self) -> Option<bool> {
        if self.lo <= self.hi && other.lo <= other.hi {
            if self.hi < other.lo {
                Some(true)
            } else if self.lo >= other.hi {
                Some(false)
            } else {
                None
            }
        } else {
            None
        }
    }

    #[must_use]
    pub const fn always_le(self, other: Self) -> Option<bool> {
        if self.lo <= self.hi && other.lo <= other.hi {
            if self.hi <= other.lo {
                Some(true)
            } else if self.lo > other.hi {
                Some(false)
            } else {
                None
            }
        } else {
            None
        }
    }

    #[must_use]
    pub const fn always_ne(self, other: Self) -> bool {
        self.lo <= self.hi && other.lo <= other.hi && (self.hi < other.lo || other.hi < self.lo)
    }
}

/// Linear congruence `modulus * Z + rem`.
/// `modulus == 0` => exact constant `rem`; `modulus == 1` => top (any integer);
/// `modulus > 1` => invariant `0 <= rem < modulus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Congruence {
    pub modulus: u64,
    pub rem: i64,
}

const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

impl Congruence {
    #[must_use]
    pub const fn top() -> Self {
        Self { modulus: 1, rem: 0 }
    }

    #[must_use]
    pub const fn from_const(c: i64) -> Self {
        Self { modulus: 0, rem: c }
    }

    #[must_use]
    pub const fn from_mod(modulus: u64, rem: i64) -> Self {
        if modulus == 0 {
            Self::from_const(rem)
        } else {
            let m = modulus as i128;
            let r = ((rem as i128).rem_euclid(m)) as i64;
            Self { modulus, rem: r }
        }
    }

    #[must_use]
    pub const fn is_even(self) -> Option<bool> {
        if self.modulus == 0 || self.modulus.is_multiple_of(2) {
            Some(self.rem.rem_euclid(2) == 0)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        let diff = (self.rem as i128 - other.rem as i128).unsigned_abs() as u64;
        let g = gcd_u64(gcd_u64(self.modulus, other.modulus), diff);
        Self::from_mod(g, self.rem)
    }

    #[must_use]
    pub const fn add(self, other: Self) -> Self {
        let g = gcd_u64(self.modulus, other.modulus);
        Self::from_mod(g, self.rem.saturating_add(other.rem))
    }

    #[must_use]
    pub const fn sub(self, other: Self) -> Self {
        let g = gcd_u64(self.modulus, other.modulus);
        Self::from_mod(g, self.rem.saturating_sub(other.rem))
    }

    #[must_use]
    pub const fn mul(self, other: Self) -> Self {
        let r_a = (self.rem as i128).unsigned_abs() as u64;
        let r_b = (other.rem as i128).unsigned_abs() as u64;
        let g1 = gcd_u64(self.modulus * other.modulus, self.modulus * r_b);
        let g = gcd_u64(g1, other.modulus * r_a);
        Self::from_mod(g, self.rem.saturating_mul(other.rem))
    }
}

/// String abstract domain tracking small constant sets or prefix/suffix + length bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StringDomain {
    Bottom,
    ConstSet(Vec<String>),
    PrefixSuffix {
        prefix: String,
        suffix: String,
        min_len: usize,
        max_len: Option<usize>,
    },
    Top,
}

impl StringDomain {
    #[must_use]
    pub fn from_const(s: &str) -> Self {
        Self::ConstSet(vec![s.to_owned()])
    }

    #[must_use]
    pub fn unknown() -> Self {
        Self::PrefixSuffix {
            prefix: String::new(),
            suffix: String::new(),
            min_len: 0,
            max_len: None,
        }
    }

    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Bottom, x) | (x, Self::Bottom) => x.clone(),
            (Self::Top, _) | (_, Self::Top) => Self::Top,
            (Self::ConstSet(a), Self::ConstSet(b)) => {
                let mut merged = a.clone();
                for s in b {
                    if !merged.contains(s) {
                        merged.push(s.clone());
                    }
                }
                if merged.len() <= MAX_CONST_SET {
                    merged.sort();
                    Self::ConstSet(merged)
                } else {
                    Self::Top
                }
            }
            _ => Self::Top,
        }
    }

    #[must_use]
    pub fn concat(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::ConstSet(a), Self::ConstSet(b))
                if a.len().saturating_mul(b.len()) <= MAX_CONST_SET =>
            {
                let mut out = Vec::with_capacity(a.len() * b.len());
                for x in a {
                    for y in b {
                        let s = format!("{x}{y}");
                        if !out.contains(&s) {
                            out.push(s);
                        }
                    }
                }
                out.sort();
                Self::ConstSet(out)
            }
            _ => {
                let (p1, _, min1, max1) = self.summary();
                let (_, s2, min2, max2) = other.summary();
                let max_len = match (max1, max2) {
                    (Some(a), Some(b)) => a.checked_add(b),
                    _ => None,
                };
                Self::PrefixSuffix {
                    prefix: p1,
                    suffix: s2,
                    min_len: min1.saturating_add(min2),
                    max_len,
                }
            }
        }
    }

    fn summary(&self) -> (String, String, usize, Option<usize>) {
        match self {
            Self::Bottom | Self::Top => (String::new(), String::new(), 0, None),
            Self::ConstSet(set) => {
                if let Some(first) = set.first() {
                    let mut pref = first.clone();
                    let mut suff = first.clone();
                    let mut min_len = first.len();
                    let mut max_len = first.len();
                    for s in &set[1..] {
                        while !s.starts_with(&pref) {
                            pref.pop();
                        }
                        while !s.ends_with(&suff) && !suff.is_empty() {
                            let next = suff.chars().next().map_or(0, char::len_utf8);
                            suff.drain(..next);
                        }
                        min_len = min_len.min(s.len());
                        max_len = max_len.max(s.len());
                    }
                    (pref, suff, min_len, Some(max_len))
                } else {
                    (String::new(), String::new(), 0, None)
                }
            }
            Self::PrefixSuffix {
                prefix,
                suffix,
                min_len,
                max_len,
            } => (prefix.clone(), suffix.clone(), *min_len, *max_len),
        }
    }

    #[must_use]
    pub fn len_interval(&self) -> IntInterval {
        let (_, _, min_len, max_len) = self.summary();
        IntInterval {
            lo: min_len as i64,
            hi: max_len.map_or(i64::from(i32::MAX), |m| m as i64),
        }
    }
}

/// Reduced-product abstract value across type, tristate bits, interval,
/// congruence, and strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AbstractValue {
    pub ty: JsTypeBitset,
    pub tnum: Tnum,
    pub interval: IntInterval,
    pub cong: Congruence,
    pub string: StringDomain,
}

impl AbstractValue {
    #[must_use]
    pub fn top() -> Self {
        Self {
            ty: JsTypeBitset::ANY,
            tnum: Tnum::unknown(),
            interval: IntInterval::top(),
            cong: Congruence::top(),
            string: StringDomain::unknown(),
        }
    }

    #[must_use]
    pub fn unknown_int32() -> Self {
        Self {
            ty: JsTypeBitset::INT32,
            tnum: Tnum::unknown(),
            interval: IntInterval::int32_full(),
            cong: Congruence::top(),
            string: StringDomain::Bottom,
        }
    }

    #[must_use]
    pub fn from_int32(c: i32) -> Self {
        let mut v = Self {
            ty: JsTypeBitset::INT32,
            tnum: Tnum::from_const(c as u32),
            interval: IntInterval::from_const(i64::from(c)),
            cong: Congruence::from_const(i64::from(c)),
            string: StringDomain::Bottom,
        };
        v.reduce();
        v
    }

    #[must_use]
    pub fn from_string(s: &str) -> Self {
        Self {
            ty: JsTypeBitset::STRING,
            tnum: Tnum::unknown(),
            interval: IntInterval::top(),
            cong: Congruence::top(),
            string: StringDomain::from_const(s),
        }
    }

    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        let mut out = Self {
            ty: self.ty.union(other.ty),
            tnum: self.tnum.join(other.tnum),
            interval: self.interval.join(other.interval),
            cong: self.cong.join(other.cong),
            string: self.string.join(&other.string),
        };
        out.reduce();
        out
    }

    /// Cross-domain reduced product exchange.
    pub fn reduce(&mut self) {
        if let Some(c) = self.interval.is_const()
            && self.ty.is_int32()
            && let Ok(c32) = i32::try_from(c)
        {
            self.tnum = Tnum::from_const(c32 as u32);
            self.cong = Congruence::from_const(c);
        }
        if let Some(u) = self.tnum.is_const()
            && self.ty.is_int32()
        {
            let s = u as i32;
            self.interval = IntInterval::from_const(i64::from(s));
            self.cong = Congruence::from_const(i64::from(s));
        } else if self.ty.is_int32() {
            if self.tnum.is_nonneg_i32() {
                let max_u = (self.tnum.value | self.tnum.mask) as i64;
                let min_u = self.tnum.value as i64;
                self.interval = self.interval.intersect(IntInterval {
                    lo: min_u,
                    hi: max_u,
                });
            } else {
                self.interval = self.interval.intersect(IntInterval::int32_full());
            }
            if let Some(even) = self.tnum.is_even() {
                let c2 = Congruence::from_mod(2, i64::from(!even));
                if self.cong.modulus == 1 {
                    self.cong = c2;
                }
            }
        }
        if self.cong.modulus != 0 && self.cong.modulus.is_multiple_of(2) && self.ty.is_int32() {
            let bit0 = if self.cong.rem.rem_euclid(2) == 0 {
                0u32
            } else {
                1u32
            };
            if (self.tnum.mask & 1) == 1 {
                self.tnum.mask &= !1;
                self.tnum.value = (self.tnum.value & !1) | bit0;
            }
        }
    }
}

/// Evaluates a pure AST expression under the reduced-product abstract domain.
pub(crate) fn eval_expr_abstract(
    expr: &Expression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> AbstractValue {
    let mut v = match strip_parens(expr) {
        Expression::NumericLiteral(n) => {
            if n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value >= f64::from(i32::MIN)
                && n.value <= f64::from(i32::MAX)
            {
                AbstractValue::from_int32(n.value as i32)
            } else {
                AbstractValue {
                    ty: JsTypeBitset::FLOAT64,
                    tnum: Tnum::unknown(),
                    interval: IntInterval::top(),
                    cong: Congruence::top(),
                    string: StringDomain::Bottom,
                }
            }
        }
        Expression::StringLiteral(s) => s
            .value
            .as_str()
            .map_or_else(AbstractValue::top, AbstractValue::from_string),
        Expression::BooleanLiteral(_) => AbstractValue {
            ty: JsTypeBitset::BOOL,
            tnum: Tnum::unknown(),
            interval: IntInterval::top(),
            cong: Congruence::top(),
            string: StringDomain::Bottom,
        },
        Expression::NullLiteral(_) => AbstractValue {
            ty: JsTypeBitset::NULL,
            tnum: Tnum::unknown(),
            interval: IntInterval::top(),
            cong: Congruence::top(),
            string: StringDomain::Bottom,
        },
        Expression::ArrayExpression(_) => AbstractValue {
            ty: JsTypeBitset::ARRAY,
            tnum: Tnum::unknown(),
            interval: IntInterval::top(),
            cong: Congruence::top(),
            string: StringDomain::Bottom,
        },
        Expression::ObjectExpression(_) => AbstractValue {
            ty: JsTypeBitset::OBJECT,
            tnum: Tnum::unknown(),
            interval: IntInterval::top(),
            cong: Congruence::top(),
            string: StringDomain::Bottom,
        },
        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_) => {
            AbstractValue {
                ty: JsTypeBitset::FUNCTION,
                tnum: Tnum::unknown(),
                interval: IntInterval::top(),
                cong: Congruence::top(),
                string: StringDomain::Bottom,
            }
        }
        Expression::Identifier(id) => {
            if id.name.as_str() == "undefined" {
                AbstractValue {
                    ty: JsTypeBitset::UNDEFINED,
                    tnum: Tnum::unknown(),
                    interval: IntInterval::top(),
                    cong: Congruence::top(),
                    string: StringDomain::Bottom,
                }
            } else if id
                .reference_id
                .get()
                .and_then(|r| unit.semantic.scoping().get_reference(r).symbol_id())
                .is_some_and(|s| int32_syms.contains(&s))
            {
                AbstractValue::unknown_int32()
            } else {
                AbstractValue::top()
            }
        }
        Expression::StaticMemberExpression(m) if m.property.name.as_str() == "length" => {
            let obj = eval_expr_abstract(&m.object, unit, int32_syms);
            if obj.ty == JsTypeBitset::STRING {
                let len_iv = obj.string.len_interval();
                AbstractValue {
                    ty: JsTypeBitset::INT32,
                    tnum: Tnum::unknown(),
                    interval: len_iv,
                    cong: Congruence::top(),
                    string: StringDomain::Bottom,
                }
            } else {
                AbstractValue::top()
            }
        }
        Expression::UnaryExpression(u) => {
            let inner = eval_expr_abstract(&u.argument, unit, int32_syms);
            match u.operator {
                UnaryOperator::BitwiseNot => AbstractValue {
                    ty: JsTypeBitset::INT32,
                    tnum: inner.tnum.bitnot(),
                    interval: IntInterval::int32_full(),
                    cong: Congruence::from_const(-1).sub(inner.cong),
                    string: StringDomain::Bottom,
                },
                UnaryOperator::UnaryNegation => {
                    if let Some(c) = inner.interval.is_const() {
                        if let Ok(neg) = i32::try_from(-c) {
                            AbstractValue::from_int32(neg)
                        } else {
                            AbstractValue::top()
                        }
                    } else if inner.ty.is_int32() {
                        AbstractValue {
                            ty: JsTypeBitset::INT32,
                            tnum: Tnum::from_const(0).sub(inner.tnum),
                            interval: IntInterval::from_const(0).sub(inner.interval),
                            cong: Congruence::from_const(0).sub(inner.cong),
                            string: StringDomain::Bottom,
                        }
                    } else {
                        AbstractValue::top()
                    }
                }
                UnaryOperator::LogicalNot => AbstractValue {
                    ty: JsTypeBitset::BOOL,
                    tnum: Tnum::unknown(),
                    interval: IntInterval::top(),
                    cong: Congruence::top(),
                    string: StringDomain::Bottom,
                },
                UnaryOperator::Typeof => {
                    let s = inner
                        .ty
                        .typeof_str()
                        .map_or_else(StringDomain::unknown, StringDomain::from_const);
                    AbstractValue {
                        ty: JsTypeBitset::STRING,
                        tnum: Tnum::unknown(),
                        interval: IntInterval::top(),
                        cong: Congruence::top(),
                        string: s,
                    }
                }
                UnaryOperator::Void => AbstractValue {
                    ty: JsTypeBitset::UNDEFINED,
                    tnum: Tnum::unknown(),
                    interval: IntInterval::top(),
                    cong: Congruence::top(),
                    string: StringDomain::Bottom,
                },
                _ => AbstractValue::top(),
            }
        }
        Expression::BinaryExpression(b) => eval_binop_abstract(b, unit, int32_syms),
        Expression::ConditionalExpression(cond) => {
            let cons = eval_expr_abstract(&cond.consequent, unit, int32_syms);
            let alt = eval_expr_abstract(&cond.alternate, unit, int32_syms);
            cons.join(&alt)
        }
        Expression::LogicalExpression(_) => AbstractValue::top(),
        _ => AbstractValue::top(),
    };
    v.reduce();
    v
}

fn same_pure_expr(a: &Expression<'_>, b: &Expression<'_>, src: &str) -> bool {
    let sa: String = crate::util::slice(src, strip_parens(a).span())
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let sb: String = crate::util::slice(src, strip_parens(b).span())
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    !sa.is_empty() && sa == sb
}

fn is_consecutive_pair<'a>(
    a: &'a Expression<'a>,
    b: &'a Expression<'a>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> bool {
    let check_plus1 = |base: &'a Expression<'a>, plus: &'a Expression<'a>| -> bool {
        if let Expression::BinaryExpression(pb) = strip_parens(plus)
            && pb.operator == BinaryOperator::Addition
            && let Expression::NumericLiteral(n) = strip_parens(&pb.right)
            && n.value == 1.0
        {
            return same_pure_expr(base, &pb.left, unit.source)
                && eval_expr_abstract(base, unit, int32_syms).ty.is_int32();
        }
        false
    };
    check_plus1(a, b) || check_plus1(b, a)
}

fn eval_binop_abstract(
    bin: &BinaryExpression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> AbstractValue {
    let l = eval_expr_abstract(&bin.left, unit, int32_syms);
    let r = eval_expr_abstract(&bin.right, unit, int32_syms);

    match bin.operator {
        BinaryOperator::BitwiseAnd => AbstractValue {
            ty: JsTypeBitset::INT32,
            tnum: l.tnum.bitand(r.tnum),
            interval: IntInterval::int32_full(),
            cong: Congruence::top(),
            string: StringDomain::Bottom,
        },
        BinaryOperator::BitwiseOR => AbstractValue {
            ty: JsTypeBitset::INT32,
            tnum: l.tnum.bitor(r.tnum),
            interval: IntInterval::int32_full(),
            cong: Congruence::top(),
            string: StringDomain::Bottom,
        },
        BinaryOperator::BitwiseXOR => AbstractValue {
            ty: JsTypeBitset::INT32,
            tnum: l.tnum.bitxor(r.tnum),
            interval: IntInterval::int32_full(),
            cong: Congruence::top(),
            string: StringDomain::Bottom,
        },
        BinaryOperator::ShiftLeft => {
            let tnum = r
                .tnum
                .is_const()
                .map_or(Tnum::unknown(), |s| l.tnum.shl_const(s));
            let cong = if let Some(s) = r.tnum.is_const()
                && (s & 0x1f) > 0
                && (s & 0x1f) <= 20
            {
                Congruence::from_mod(1u64 << (s & 0x1f), 0)
            } else {
                Congruence::top()
            };
            AbstractValue {
                ty: JsTypeBitset::INT32,
                tnum,
                interval: IntInterval::int32_full(),
                cong,
                string: StringDomain::Bottom,
            }
        }
        BinaryOperator::ShiftRight => {
            let tnum = r
                .tnum
                .is_const()
                .map_or(Tnum::unknown(), |s| l.tnum.shr_const(s));
            AbstractValue {
                ty: JsTypeBitset::INT32,
                tnum,
                interval: IntInterval::int32_full(),
                cong: Congruence::top(),
                string: StringDomain::Bottom,
            }
        }
        BinaryOperator::ShiftRightZeroFill => {
            let tnum = r
                .tnum
                .is_const()
                .map_or(Tnum::unknown(), |s| l.tnum.ushr_const(s));
            AbstractValue {
                ty: JsTypeBitset::FLOAT64,
                tnum,
                interval: IntInterval::top(),
                cong: Congruence::top(),
                string: StringDomain::Bottom,
            }
        }
        BinaryOperator::Addition => {
            if l.ty == JsTypeBitset::STRING || r.ty == JsTypeBitset::STRING {
                return AbstractValue {
                    ty: JsTypeBitset::STRING,
                    tnum: Tnum::unknown(),
                    interval: IntInterval::top(),
                    cong: Congruence::top(),
                    string: l.string.concat(&r.string),
                };
            }
            if l.ty.is_exact_int() && r.ty.is_exact_int() {
                let sum_iv = l.interval.add(r.interval);
                let fits_i32 = sum_iv.lo >= i64::from(i32::MIN) && sum_iv.hi <= i64::from(i32::MAX);
                let fits_safe = sum_iv.lo >= -(1i64 << 52) && sum_iv.hi <= (1i64 << 52);
                AbstractValue {
                    ty: if fits_i32 {
                        JsTypeBitset::INT32
                    } else if fits_safe {
                        JsTypeBitset::EXACT_INT
                    } else {
                        JsTypeBitset::NUMBER
                    },
                    tnum: if fits_i32 {
                        l.tnum.add(r.tnum)
                    } else {
                        Tnum::unknown()
                    },
                    interval: sum_iv,
                    cong: l.cong.add(r.cong),
                    string: StringDomain::Bottom,
                }
            } else {
                AbstractValue::top()
            }
        }
        BinaryOperator::Subtraction => {
            if l.ty.is_exact_int() && r.ty.is_exact_int() {
                let diff_iv = l.interval.sub(r.interval);
                let fits_i32 =
                    diff_iv.lo >= i64::from(i32::MIN) && diff_iv.hi <= i64::from(i32::MAX);
                let fits_safe = diff_iv.lo >= -(1i64 << 52) && diff_iv.hi <= (1i64 << 52);
                AbstractValue {
                    ty: if fits_i32 {
                        JsTypeBitset::INT32
                    } else if fits_safe {
                        JsTypeBitset::EXACT_INT
                    } else {
                        JsTypeBitset::NUMBER
                    },
                    tnum: if fits_i32 {
                        l.tnum.sub(r.tnum)
                    } else {
                        Tnum::unknown()
                    },
                    interval: diff_iv,
                    cong: l.cong.sub(r.cong),
                    string: StringDomain::Bottom,
                }
            } else {
                AbstractValue::top()
            }
        }
        BinaryOperator::Multiplication => {
            if l.ty.is_exact_int() && r.ty.is_exact_int() {
                let mut cong = l.cong.mul(r.cong);
                let is_consec = is_consecutive_pair(&bin.left, &bin.right, unit, int32_syms);
                if is_consec {
                    cong = Congruence::from_mod(2, 0);
                }
                let prod_iv = l.interval.mul(r.interval);
                let fits_i32 =
                    prod_iv.lo >= i64::from(i32::MIN) && prod_iv.hi <= i64::from(i32::MAX);
                let tnum = if fits_i32 {
                    let mut m = l.tnum.mul(r.tnum);
                    if is_consec && (m.mask & 1) == 1 {
                        m.mask &= !1;
                        m.value &= !1;
                    }
                    m
                } else {
                    Tnum::unknown()
                };
                // Even if `f64` rounds `(n * (n + 1))` above `2^53` when `n` is a large Int32,
                // every `f64` above `2^53` is an even integer, so `is_consec` parity still holds!
                let ty = if fits_i32 {
                    JsTypeBitset::INT32
                } else if is_consec || (prod_iv.lo >= -(1i64 << 52) && prod_iv.hi <= (1i64 << 52)) {
                    JsTypeBitset::EXACT_INT
                } else {
                    JsTypeBitset::NUMBER
                };
                AbstractValue {
                    ty,
                    tnum,
                    interval: prod_iv,
                    cong,
                    string: StringDomain::Bottom,
                }
            } else {
                AbstractValue::top()
            }
        }
        BinaryOperator::Remainder => {
            if let Some(2) = r.interval.is_const()
                && l.ty.is_exact_int()
                && let Some(even) = l.cong.is_even().or_else(|| l.tnum.is_even())
                && even
            {
                return AbstractValue::from_int32(0);
            }
            AbstractValue::top()
        }
        _ => AbstractValue::top(),
    }
}

/// Attempts to prove a boolean opaque predicate using our reduced-product abstract domain.
pub(crate) fn prove_predicate_abstract(
    expr: &Expression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> Option<bool> {
    match strip_parens(expr) {
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
            prove_predicate_abstract(&u.argument, unit, int32_syms).map(|b| !b)
        }
        Expression::LogicalExpression(log) => {
            let l = prove_predicate_abstract(&log.left, unit, int32_syms);
            let r = prove_predicate_abstract(&log.right, unit, int32_syms);
            match log.operator {
                LogicalOperator::Or => match (l, r) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                },
                LogicalOperator::And => match (l, r) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                },
                LogicalOperator::Coalesce => None,
            }
        }
        Expression::BinaryExpression(bin) => prove_comparison(bin, unit, int32_syms),
        _ => None,
    }
}

fn prove_comparison(
    bin: &BinaryExpression<'_>,
    unit: &SyntaxUnit<'_, '_>,
    int32_syms: &BTreeSet<SymbolId>,
) -> Option<bool> {
    let l = eval_expr_abstract(&bin.left, unit, int32_syms);
    let r = eval_expr_abstract(&bin.right, unit, int32_syms);

    match bin.operator {
        BinaryOperator::StrictEquality
        | BinaryOperator::Equality
        | BinaryOperator::StrictInequality
        | BinaryOperator::Inequality => {
            let is_eq = matches!(
                bin.operator,
                BinaryOperator::StrictEquality | BinaryOperator::Equality
            );
            // Constant string equality / inequality (including `typeof expr === "string"`).
            if let (StringDomain::ConstSet(a), StringDomain::ConstSet(b)) = (&l.string, &r.string)
                && a.len() == 1
                && b.len() == 1
            {
                return Some((a[0] == b[0]) == is_eq);
            }
            // Strict equality between disjoint types is always false (strict) except NaN etc.
            if matches!(
                bin.operator,
                BinaryOperator::StrictEquality | BinaryOperator::StrictInequality
            ) && l.ty.intersect(r.ty).is_empty()
                && !l.ty.is_empty()
                && !r.ty.is_empty()
            {
                return Some(!is_eq);
            }
            // Integer constant equality / disjoint Tnum or Interval or Congruence.
            if let (Some(a), Some(b)) = (l.interval.is_const(), r.interval.is_const())
                && l.ty.is_int32()
                && r.ty.is_int32()
            {
                return Some((a == b) == is_eq);
            }
            if l.ty.is_int32() && r.ty.is_int32() {
                if ((l.tnum.value ^ r.tnum.value) & !(l.tnum.mask | r.tnum.mask)) != 0 {
                    return Some(!is_eq);
                }
                if l.interval.always_ne(r.interval) {
                    return Some(!is_eq);
                }
                if l.tnum.is_nonzero_i32() && r.tnum.is_const() == Some(0) {
                    return Some(!is_eq);
                }
                if r.tnum.is_nonzero_i32() && l.tnum.is_const() == Some(0) {
                    return Some(!is_eq);
                }
                if l.cong.modulus != 0
                    && l.cong.modulus == r.cong.modulus
                    && l.cong.rem != r.cong.rem
                {
                    return Some(!is_eq);
                }
            }
            None
        }
        BinaryOperator::LessThan => l.interval.always_lt(r.interval),
        BinaryOperator::LessEqualThan => l.interval.always_le(r.interval),
        BinaryOperator::GreaterThan => r.interval.always_lt(l.interval),
        BinaryOperator::GreaterEqualThan => r.interval.always_le(l.interval),
        _ => None,
    }
}
