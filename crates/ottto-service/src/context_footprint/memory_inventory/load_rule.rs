//! How much of `MEMORY.md` Claude Code loads at session start, counted the
//! way it counts: frontmatter, comment blocks and outer blank space are not
//! part of the 200 lines and 25,000 UTF-16 units.

use crate::context_file_counts::AUTO_MEMORY_LIMIT;
use std::borrow::Cow;

/// The Claude Code version this rule was compared with, on the outgoing
/// request. Reverify when the harness changes how it loads the file.
pub(super) const LOAD_RULE: &str = "claude-code-2.1.357";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LoadCounts {
    pub(super) lines: u64,
    pub(super) chars_utf16: u64,
    pub(super) loaded_lines: u64,
}

/// None when the file has a comment block next to Markdown this rule does
/// not follow (see [`without_comment_blocks`]).
pub(super) fn load_counts(text: &str) -> Option<LoadCounts> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let text = without_comment_blocks(without_frontmatter(text))?;
    let text = text.trim_matches(js_space);
    let mut counts = LoadCounts {
        lines: 0,
        chars_utf16: 0,
        loaded_lines: 0,
    };
    if text.is_empty() {
        return Some(counts);
    }
    for line in text.split('\n') {
        counts.chars_utf16 += u64::from(counts.lines > 0) + line.encode_utf16().count() as u64;
        counts.lines += 1;
        if counts.lines <= AUTO_MEMORY_LIMIT.0 as u64
            && counts.chars_utf16 <= AUTO_MEMORY_LIMIT.1 as u64
        {
            counts.loaded_lines = counts.lines;
        }
    }
    Some(counts)
}

/// JavaScript's `\s` and `trim()`: unlike `char::is_whitespace` it has the
/// byte order mark and not U+0085.
fn js_space(c: char) -> bool {
    c == '\u{feff}' || (c != '\u{85}' && c.is_whitespace())
}

/// A leading `---` line, then everything through the next `---`, wherever in
/// a line that is, and the space after it.
fn without_frontmatter(text: &str) -> &str {
    let Some(rest) = text.strip_prefix("---") else {
        return text;
    };
    let body = rest.trim_start_matches(js_space);
    if !rest[..rest.len() - body.len()].contains('\n') {
        return text;
    }
    match body.find("---") {
        Some(end) => body[end + 3..].trim_start_matches(js_space),
        None => text,
    }
}

/// The text without its comment blocks: a comment that starts a line, with
/// the blank lines after it. Text after the comment on its last line stays,
/// and so does a comment inside a line. Only when a block is removed do CRLF
/// line ends become LF. None when a comment may belong to another Markdown
/// block (a fence, HTML, an indented block, an underlined heading), where
/// Claude Code keeps it.
fn without_comment_blocks(text: &str) -> Option<Cow<'_, str>> {
    let starts_comment = |line: &str| line.trim_start_matches(js_space).starts_with("<!--");
    if !text.split(['\n', '\r']).any(starts_comment) {
        return Some(Cow::Borrowed(text));
    }
    let lf = text.replace("\r\n", "\n").replace('\r', "\n");
    if lf.contains("```") || lf.contains("~~~") {
        return None;
    }
    let mut after_text = false;
    for line in lf.split('\n') {
        let trimmed = line.trim_matches(js_space);
        let underline = !trimmed.is_empty()
            && (trimmed.bytes().all(|b| b == b'-') || trimmed.bytes().all(|b| b == b'='));
        if (trimmed.starts_with('<') && !line.starts_with("<!--")) || (underline && after_text) {
            return None;
        }
        after_text = !trimmed.is_empty();
    }
    let mut out = String::with_capacity(lf.len());
    let mut rest = lf.as_str();
    let mut removed = false;
    while !rest.is_empty() {
        let line_end = |from: usize| rest[from..].find('\n').map_or(rest.len(), |at| from + at);
        if !rest.starts_with("<!--") {
            let end = (line_end(0) + 1).min(rest.len());
            out.push_str(&rest[..end]);
            rest = &rest[end..];
            continue;
        }
        if rest.starts_with("<!-->") || rest.starts_with("<!--->") {
            return None;
        }
        let Some(close) = rest[4..].find("-->") else {
            out.push_str(rest);
            break;
        };
        let end = line_end(4 + close);
        let blank = rest[end..].len() - rest[end..].trim_start_matches('\n').len();
        let block = without_comments(&rest[..end + blank]);
        if !block.trim_matches(js_space).is_empty() {
            out.push_str(&block);
        }
        rest = &rest[end + blank..];
        removed = true;
    }
    Some(if removed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(text)
    })
}

fn without_comments(mut block: &str) -> String {
    let mut out = String::new();
    while let Some(open) = block.find("<!--") {
        let Some(close) = block[open + 4..].find("-->") else {
            break;
        };
        out.push_str(&block[..open]);
        block = &block[open + 4 + close + 3..];
    }
    out + block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(from: usize, to: usize, width: usize) -> Vec<String> {
        (from..=to)
            .map(|n| format!("{:<width$}", format!("L{n:04}")).replace(' ', "x"))
            .collect()
    }

    fn block(from: usize, to: usize) -> String {
        rows(from, to, 20).join("\n") + "\n"
    }

    /// `(lines, loaded lines)` as Claude Code 2.1.357 reported them for the
    /// same files in the warning it adds to a request.
    #[test]
    fn counts_match_what_claude_code_reported() {
        let (head, tail) = (block(1, 100), block(101, 205));
        let note = "<!-- note one\nnote two -->";
        let crlf = |text: String| text.replace('\n', "\r\n");
        let wide = |from, to| rows(from, to, 200).join("\n") + "\n";
        for (name, text, expected) in [
            ("at the limit", block(1, 200), (200, 200)),
            ("one line over", block(1, 201), (201, 200)),
            (
                "outer blank lines",
                format!("\n\n\n{}\n\n\n", block(1, 200)),
                (200, 200),
            ),
            (
                "other outer space",
                format!("\u{a0}\n{}\u{3000}\n\u{c}\n", block(1, 205)),
                (205, 200),
            ),
            (
                "U+0085 stays",
                format!("\u{85}\n{}", block(1, 205)),
                (206, 200),
            ),
            (
                "frontmatter",
                format!("---\nname: a\n---\n\n\n{}", block(1, 205)),
                (205, 200),
            ),
            (
                "mark and frontmatter",
                format!("\u{feff}---\nname: a\n---\n{}", block(1, 205)),
                (205, 200),
            ),
            (
                "CRLF frontmatter",
                crlf(format!("---\nname: a\n---\n{}", block(1, 205))),
                (205, 200),
            ),
            (
                "dashes in frontmatter",
                format!("---\nname: a --- b\ntype: c\n---\n{}", block(1, 205)),
                (208, 200),
            ),
            (
                "open frontmatter",
                format!("---\nname: a\n{}", block(1, 205)),
                (207, 200),
            ),
            (
                "comment, blank lines after",
                format!("{head}{note}\n\n\n\n{tail}"),
                (205, 200),
            ),
            (
                "comment, blank lines before",
                format!("{head}\n\n{note}\n{tail}"),
                (207, 200),
            ),
            (
                "comment, spaces after",
                format!("{head}{note}\n\n  \n\n{tail}"),
                (207, 200),
            ),
            (
                "text after a comment",
                format!("{head}<!-- a --> after\n{tail}"),
                (206, 200),
            ),
            (
                "two comments on a line",
                format!("{head}<!-- a --><!-- b -->\n{tail}"),
                (205, 200),
            ),
            (
                "open comment",
                format!("{head}<!-- open\n{tail}"),
                (206, 200),
            ),
            (
                "comment first",
                format!("{note}\n\n# T\n\n{}", block(1, 205)),
                (207, 200),
            ),
            ("CRLF counts", crlf(wide(1, 130)), (130, 123)),
            (
                "CRLF beside a comment does not",
                crlf(format!("{}<!-- a -->\n{}", wide(1, 60), wide(61, 130))),
                (130, 124),
            ),
            (
                "comments in lines stay",
                crlf(rows(1, 130, 190).join(" <!-- a -->\n") + "\n"),
                (130, 123),
            ),
            (
                "long first line",
                "x".repeat(25_001) + "\n" + &block(1, 5),
                (6, 0),
            ),
            ("empty", "\n \n".to_string(), (0, 0)),
        ] {
            let counts = load_counts(&text).unwrap();
            assert_eq!((counts.lines, counts.loaded_lines), expected, "{name}");
        }
    }

    #[test]
    fn units_are_utf16_and_the_limit_is_inclusive() {
        // The first 124 lines and the line end after them are 24,924 units.
        for (last, loaded) in [(76, 125), (77, 124)] {
            let mut all = rows(1, 124, 200);
            all.push("é".repeat(last));
            all.push("😀".to_string());
            let counts = load_counts(&all.join("\n")).unwrap();
            assert_eq!(counts.lines, 126);
            assert_eq!(counts.chars_utf16, 24_924 + last as u64 + 3);
            assert_eq!(counts.loaded_lines, loaded);
        }
    }

    #[test]
    fn a_comment_beside_other_markdown_blocks_gives_no_count() {
        for text in [
            "a\n```\n<!-- a -->\n```\n",
            "- a\n  <!-- a -->\n",
            "<div>\n<!-- a -->\n</div>\n",
            "a\n<!-- a\nb -->\nc\n---\n",
            "<!--> a\n",
        ] {
            assert_eq!(load_counts(text), None, "{text:?}");
        }
        assert!(load_counts("```\ncode\n```\n<div>\na <!-- b -->\n").is_some());
        assert!(load_counts("a\n\n---\n\n<!-- a -->\nb\n").is_some());
    }
}
