//! Known obfuscator tool signatures (for example `javascript-obfuscator` /
//! obfuscator.io) separated from general AST anti-debug and scaffold passes.

/// Probe strings that identify a `javascript-obfuscator` self-defending /
/// debug-protection marker payload.
pub(crate) const SELF_MARKERS: [&str; 3] = [
    "(((.+)+)+)+$",
    "function *\\( *\\)",
    "\\+\\+ *(?:[a-zA-Z_$][0-9a-zA-Z_$]*)",
];

/// Pattern sources stored by the debug-protection class template.
pub(crate) const CLASS_MARKERS: [&str; 2] = [r"\w+ *\(\) *{\w+ *", r#"['|"].+['|"];? *}"#];

/// Returns true when a string literal is a known anti-analysis probe.
pub(crate) fn is_self_marker(value: &str) -> bool {
    SELF_MARKERS.contains(&value)
}

/// True for names shaped like obfuscator-generated identifiers.
///
/// `javascript-obfuscator` emits `_0x1a2b3c`, but combined bundles often
/// namespace those names further (`a0_0x1091`). Any identifier prefix before
/// the `_0x` marker is allowed; the hexadecimal suffix is what identifies the
/// generated name.
pub(crate) fn is_obfuscator_name(name: &str) -> bool {
    let Some(index) = name.find("_0x").or_else(|| name.find("_0X")) else {
        return false;
    };
    let prefix = &name[..index];
    let rest = &name[index + 3..];
    prefix
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
        && rest.len() >= 3
        && rest.chars().all(|character| character.is_ascii_hexdigit())
}
