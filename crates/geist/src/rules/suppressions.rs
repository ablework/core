//! Inline suppression directives parsed from comments.

use std::collections::HashMap;

use prism::{SyntaxUnit, ast::Comment, line_index::LineIndex};

#[derive(Debug, Clone, PartialEq, Eq)]
enum RuleFilter {
    All,
    Only(Vec<String>),
}

impl RuleFilter {
    fn matches(&self, rule_id: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(rules) => rules.iter().any(|rule| rule == rule_id),
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Only(rules) if rules.is_empty())
    }
}

#[derive(Debug, Default)]
pub struct Suppressions {
    line_filters: HashMap<u32, Vec<RuleFilter>>,
    ranges: Vec<(u32, u32, RuleFilter)>,
}

impl Suppressions {
    #[must_use]
    pub fn from_unit(unit: &SyntaxUnit<'_, '_>) -> Self {
        Self::from_comments(unit.comments, unit.source, unit.line_index)
    }

    #[must_use]
    pub fn from_comments(comments: &[Comment], source: &str, line_index: &LineIndex) -> Self {
        let mut events = Vec::new();
        for comment in comments {
            let content_span = comment.content_span();
            let Some(content) = source.get(content_span.start as usize..content_span.end as usize)
            else {
                continue;
            };
            let base_line = line_index.point(source, comment.span.start).line;
            for (offset, line) in content.split('\n').enumerate() {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if let Some((kind, filter)) = parse_directive(line) {
                    events.push(ParsedEvent {
                        line: base_line + offset as u32,
                        column: comment.span.start,
                        kind,
                        filter,
                    });
                }
            }
        }
        events.sort_by_key(|event| (event.line, event.column));
        Self::build(events)
    }

    fn build(events: Vec<ParsedEvent>) -> Self {
        let mut suppressions = Self::default();
        let mut all_start: Option<u32> = None;
        let mut rule_starts: HashMap<String, u32> = HashMap::new();

        for event in events {
            if event.filter.is_empty() {
                continue;
            }
            match event.kind {
                DirectiveKind::DisableLine => {
                    suppressions
                        .line_filters
                        .entry(event.line)
                        .or_default()
                        .push(event.filter);
                }
                DirectiveKind::DisableNextLine => {
                    suppressions
                        .line_filters
                        .entry(event.line.saturating_add(1))
                        .or_default()
                        .push(event.filter);
                }
                DirectiveKind::Disable => match &event.filter {
                    RuleFilter::All => {
                        close_rule_ranges(&mut suppressions.ranges, &mut rule_starts, event.line);
                        all_start.get_or_insert(event.line);
                    }
                    RuleFilter::Only(rules) => {
                        if all_start.is_some() {
                            continue;
                        }
                        for rule in rules {
                            rule_starts.entry(rule.clone()).or_insert(event.line);
                        }
                    }
                },
                DirectiveKind::Enable => match &event.filter {
                    RuleFilter::All => {
                        if let Some(start) = all_start.take() {
                            suppressions
                                .ranges
                                .push((start, event.line, RuleFilter::All));
                        }
                        close_rule_ranges(&mut suppressions.ranges, &mut rule_starts, event.line);
                    }
                    RuleFilter::Only(rules) => {
                        for rule in rules {
                            if let Some(start) = rule_starts.remove(rule) {
                                suppressions.ranges.push((
                                    start,
                                    event.line,
                                    RuleFilter::Only(vec![rule.clone()]),
                                ));
                            }
                        }
                    }
                },
            }
        }

        if let Some(start) = all_start {
            suppressions.ranges.push((start, u32::MAX, RuleFilter::All));
        }
        close_rule_ranges(&mut suppressions.ranges, &mut rule_starts, u32::MAX);
        suppressions
    }

    #[must_use]
    pub fn is_suppressed(&self, line: u32, rule_id: &str) -> bool {
        if self
            .line_filters
            .get(&line)
            .is_some_and(|filters| filters.iter().any(|filter| filter.matches(rule_id)))
        {
            return true;
        }
        self.ranges
            .iter()
            .any(|(start, end, filter)| line >= *start && line < *end && filter.matches(rule_id))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.line_filters.is_empty() && self.ranges.is_empty()
    }
}

fn close_rule_ranges(
    ranges: &mut Vec<(u32, u32, RuleFilter)>,
    starts: &mut HashMap<String, u32>,
    end: u32,
) {
    for (rule, start) in starts.drain() {
        ranges.push((start, end, RuleFilter::Only(vec![rule])));
    }
}

#[derive(Debug, Clone, Copy)]
enum DirectiveKind {
    Disable,
    Enable,
    DisableLine,
    DisableNextLine,
}

struct ParsedEvent {
    line: u32,
    column: u32,
    kind: DirectiveKind,
    filter: RuleFilter,
}

fn parse_directive(line: &str) -> Option<(DirectiveKind, RuleFilter)> {
    let trimmed = line.trim().trim_start_matches('*').trim();
    let marker = trimmed.find("analyzer-")?;
    let rest = &trimmed[marker + "analyzer-".len()..];
    let (name, arguments) = match rest.find(|character: char| character.is_whitespace()) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    let name = name.trim_end_matches([':', ';', '.']);
    let kind = match name {
        "disable" => DirectiveKind::Disable,
        "enable" => DirectiveKind::Enable,
        "disable-line" => DirectiveKind::DisableLine,
        "disable-next-line" => DirectiveKind::DisableNextLine,
        _ => return None,
    };
    Some((kind, parse_filter(arguments)))
}

fn parse_filter(arguments: &str) -> RuleFilter {
    let mut head = arguments;
    if let Some((before, _)) = head.split_once(" -- ") {
        head = before;
    }
    if let Some((before, _)) = head.split_once(" — ") {
        head = before;
    }
    let arguments = head.trim();
    if arguments.is_empty() {
        return RuleFilter::All;
    }
    let rules = arguments
        .split(|character: char| character.is_whitespace() || character == ',')
        .map(|rule| rule.trim_matches([';', ':']).trim())
        .filter(|rule| !rule.is_empty())
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if rules.is_empty() {
        RuleFilter::All
    } else {
        RuleFilter::Only(rules)
    }
}

// Keep module name expected by lib.rs? lib.rs uses `directives` module and re-exports Suppressions.
// Alias for compatibility with engine's expected `suppression` module name is handled in engine.

#[cfg(test)]
mod tests {
    use std::path::Path;

    use prism::analyze_file;

    use super::*;

    #[test]
    fn line_and_next_line_directives_apply_only_to_named_rules() {
        let source = "\
const first = 1; // analyzer-disable-line correct/no-debugger
// analyzer-disable-next-line sec/hardcoded-secret
debugger;
debugger;
";
        analyze_file(Path::new("test.js"), source, |unit| {
            let suppressions = Suppressions::from_unit(unit);
            assert!(suppressions.is_suppressed(1, "correct/no-debugger"));
            assert!(!suppressions.is_suppressed(1, "sec/hardcoded-secret"));
            assert!(suppressions.is_suppressed(3, "sec/hardcoded-secret"));
            assert!(!suppressions.is_suppressed(3, "correct/no-debugger"));
            assert!(!suppressions.is_suppressed(4, "correct/no-debugger"));
        });
    }

    #[test]
    fn ranges_open_and_close() {
        let source = "\
/* analyzer-disable sec/hardcoded-secret */
const token = \"x\";
/* analyzer-enable sec/hardcoded-secret */
const other = 1;
/* analyzer-disable */
debugger;
";
        analyze_file(Path::new("test.js"), source, |unit| {
            let suppressions = Suppressions::from_unit(unit);
            assert!(suppressions.is_suppressed(2, "sec/hardcoded-secret"));
            assert!(!suppressions.is_suppressed(4, "sec/hardcoded-secret"));
            assert!(suppressions.is_suppressed(6, "correct/no-debugger"));
            assert!(suppressions.is_suppressed(6, "sec/sql-injection"));
        });
    }
}
