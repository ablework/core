//! Pure-Rust Wadler–Lindig pretty-printer (`Doc` IR + linear-time `fits()`).
//!
//! Implements the classic Prettier / Biome / Wadler (1998) algebraic document
//! layout model in ~120 lines with zero external dependencies so post-codegen
//! formatting can compose groups, indentation, soft/hard breaks, and
//! break-conditional delimiters cleanly.

#[derive(Debug, Clone)]
pub(crate) enum Doc {
    Text(String),
    Line,
    SoftLine,
    HardLine,
    Concat(Vec<Doc>),
    Indent(usize, Box<Doc>),
    Group(Box<Doc>),
    IfBreak { flat: Box<Doc>, broken: Box<Doc> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Flat,
    Break,
}

impl Doc {
    pub(crate) fn text(s: impl Into<String>) -> Self {
        Self::Text(s.into())
    }

    pub(crate) fn line() -> Self {
        Self::Line
    }

    pub(crate) fn soft_line() -> Self {
        Self::SoftLine
    }

    pub(crate) fn hard_line() -> Self {
        Self::HardLine
    }

    pub(crate) fn concat(items: Vec<Self>) -> Self {
        Self::Concat(items)
    }

    pub(crate) fn indent(width: usize, inner: Self) -> Self {
        Self::Indent(width, Box::new(inner))
    }

    pub(crate) fn group(inner: Self) -> Self {
        Self::Group(Box::new(inner))
    }

    pub(crate) fn if_break(flat: Self, broken: Self) -> Self {
        Self::IfBreak {
            flat: Box::new(flat),
            broken: Box::new(broken),
        }
    }

    pub(crate) fn join(sep: Self, items: Vec<Self>) -> Self {
        let mut out = Vec::with_capacity(items.len().saturating_mul(2));
        for (i, item) in items.into_iter().enumerate() {
            if i > 0 {
                out.push(sep.clone());
            }
            out.push(item);
        }
        Self::Concat(out)
    }

    /// Renders this document into a string with `max_width` columns and an
    /// initial line indentation of `base_indent` spaces.
    #[must_use]
    pub(crate) fn render(&self, max_width: usize, base_indent: usize) -> String {
        let mut out = String::new();
        let mut col = base_indent;
        let mut stack: Vec<(usize, Mode, &Doc)> = vec![(base_indent, Mode::Break, self)];

        while let Some((indent, mode, doc)) = stack.pop() {
            match doc {
                Self::Text(s) => {
                    out.push_str(s);
                    if let Some(pos) = s.rfind('\n') {
                        col = s.len() - pos - 1;
                    } else {
                        col += s.len();
                    }
                }
                Self::Line => match mode {
                    Mode::Flat => {
                        out.push(' ');
                        col += 1;
                    }
                    Mode::Break => {
                        out.push('\n');
                        for _ in 0..indent {
                            out.push(' ');
                        }
                        col = indent;
                    }
                },
                Self::SoftLine => match mode {
                    Mode::Flat => {}
                    Mode::Break => {
                        out.push('\n');
                        for _ in 0..indent {
                            out.push(' ');
                        }
                        col = indent;
                    }
                },
                Self::HardLine => {
                    out.push('\n');
                    for _ in 0..indent {
                        out.push(' ');
                    }
                    col = indent;
                }
                Self::Concat(items) => {
                    for item in items.iter().rev() {
                        stack.push((indent, mode, item));
                    }
                }
                Self::Indent(delta, inner) => {
                    stack.push((indent + delta, mode, inner));
                }
                Self::IfBreak { flat, broken } => match mode {
                    Mode::Flat => stack.push((indent, mode, flat)),
                    Mode::Break => stack.push((indent, mode, broken)),
                },
                Self::Group(inner) => {
                    let rem = (max_width as isize) - (col as isize);
                    let group_mode = if fits(rem, &[(indent, Mode::Flat, inner)]) {
                        Mode::Flat
                    } else {
                        Mode::Break
                    };
                    stack.push((indent, group_mode, inner));
                }
            }
        }
        out
    }
}

fn fits(mut rem: isize, initial: &[(usize, Mode, &Doc)]) -> bool {
    let mut stack: Vec<(usize, Mode, &Doc)> = initial.to_vec();
    while let Some((indent, mode, doc)) = stack.pop() {
        if rem < 0 {
            return false;
        }
        match doc {
            Doc::Text(s) => {
                if let Some(pos) = s.find('\n') {
                    return rem - (pos as isize) >= 0;
                }
                rem -= s.len() as isize;
            }
            Doc::Line => match mode {
                Mode::Flat => rem -= 1,
                Mode::Break => return true,
            },
            Doc::SoftLine => match mode {
                Mode::Flat => {}
                Mode::Break => return true,
            },
            Doc::HardLine => return false,
            Doc::Concat(items) => {
                for item in items.iter().rev() {
                    stack.push((indent, mode, item));
                }
            }
            Doc::Indent(delta, inner) => stack.push((indent + delta, mode, inner)),
            Doc::IfBreak { flat, broken } => match mode {
                Mode::Flat => stack.push((indent, mode, flat)),
                Mode::Break => stack.push((indent, mode, broken)),
            },
            Doc::Group(inner) => stack.push((indent, Mode::Flat, inner)),
        }
    }
    rem >= 0
}
