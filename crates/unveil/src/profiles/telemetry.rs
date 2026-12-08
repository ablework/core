//! Declarative telemetry boilerplate signatures for opt-in `--strip-telemetry`.

/// A known top-level telemetry wrapper pattern that may be collapsed to a
/// marker comment when `--strip-telemetry` is explicitly requested.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TelemetryPattern {
    pub(crate) label: &'static str,
    pub(crate) markers: &'static [&'static str],
    pub(crate) max_bytes: usize,
}

impl TelemetryPattern {
    #[must_use]
    pub(crate) fn matches(&self, slice: &str) -> bool {
        slice.len() <= self.max_bytes && self.markers.iter().any(|marker| slice.contains(marker))
    }
}

/// Built-in telemetry wrapper signatures.
pub(crate) const PATTERNS: &[TelemetryPattern] = &[TelemetryPattern {
    label: "_sentryDebugIds",
    markers: &["_sentryDebugIds", "_sentryDebugIdIdentifier"],
    max_bytes: 2048,
}];
