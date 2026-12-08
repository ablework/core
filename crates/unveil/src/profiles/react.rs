//! React, React Compiler, JSX runtime, and React ecosystem hint profile.
//!
//! Keeps framework-specific `(0, ns.fn)(...)` unwrapping and hook/cache naming
//! rules out of the general de-minification and renaming passes.

use oxc_ast::ast::{CallExpression, Expression};

use crate::util::strip_parens;

/// Exports known not to depend on a `this` receiver when invoked through a
/// bundler namespace object (`(0, ns.useState)(...)` -> `ns.useState(...)`).
const THIS_FREE_EXPORTS: &[&str] = &[
    // JSX runtime
    "jsx",
    "jsxs",
    "jsxDEV",
    "jsxsDEV",
    // React hooks & core APIs
    "useState",
    "useEffect",
    "useMemo",
    "useCallback",
    "useRef",
    "useContext",
    "useLayoutEffect",
    "useSyncExternalStore",
    "useId",
    "use",
    "useEffectEvent",
    "useReducer",
    "useImperativeHandle",
    "useTransition",
    "useDeferredValue",
    "useOptimistic",
    "useActionState",
    "createContext",
    "createElement",
    "cloneElement",
    "forwardRef",
    "memo",
    "lazy",
    "startTransition",
    // ReactDOM
    "hydrateRoot",
    "createRoot",
    "flushSync",
    "createPortal",
    // Relay
    "readFragment",
    "useFragment",
    "useLazyLoadQuery",
    "usePaginationFragment",
    "useRefetchableFragment",
    "useMutation",
    "useRelayEnvironment",
    "useSyncExternalStoreWithSelector",
    // Router / state / query / styling libraries
    "useRouter",
    "useNavigate",
    "useParams",
    "useSearchParams",
    "useLocation",
    "useAtom",
    "useAtomValue",
    "useSetAtom",
    "useQuery",
    "useQueryClient",
    "useSelector",
    "useDispatch",
    "useStore",
    "createSelector",
    "clsx",
    "cn",
    "styled",
    "css",
    "keyframes",
];

/// Returns true for React Compiler's `c(N)` memo-cache initializer call.
fn is_react_compiler_cache_call(prop: &str, call: &CallExpression<'_>) -> bool {
    prop == "c"
        && call.arguments.len() == 1
        && matches!(
            call.arguments[0].as_expression().map(strip_parens),
            Some(Expression::NumericLiteral(n))
                if n.value.is_finite() && n.value >= 0.0 && n.value.fract() == 0.0
        )
}

pub(crate) fn is_this_free_export(prop: &str, call: &CallExpression<'_>) -> bool {
    is_react_compiler_cache_call(prop, call) || THIS_FREE_EXPORTS.contains(&prop)
}

pub(crate) fn infer_ident_call_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "useId" => "id",
        "useRef" | "createRef" => "ref",
        "useContext" => "ctx",
        "useRelayEnvironment" => "relayEnv",
        "useDeferredValue" => "deferred",
        "createContext" => "context",
        _ => return None,
    })
}

pub(crate) fn infer_member_call_name(
    prop: &str,
    call: &CallExpression<'_>,
) -> Option<&'static str> {
    if is_react_compiler_cache_call(prop, call) {
        return Some("$cache");
    }
    infer_ident_call_name(prop)
}

pub(crate) fn infer_destructured_pair(callee_name: &str) -> Option<(&'static str, &'static str)> {
    match callee_name {
        "useState" => Some(("state", "setState")),
        _ => None,
    }
}
