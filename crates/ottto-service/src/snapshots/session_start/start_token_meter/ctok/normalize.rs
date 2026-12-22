//! ctok's v4.8 normalization, run boundaries and marked text stream.

use super::{Stream, BOW, EOW, SHIFT};
use std::borrow::Cow;
use unicode_normalization::UnicodeNormalization;

// Remove reserved namespaces before NFC or stripping controls. Preserve
// the tag's closing slash and leave a prefix with no following name intact.
fn namespaces(text: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut start = 0;
    for (lt, _) in text.match_indices('<') {
        let after = &text[lt + 1..];
        let mut rest = after.strip_prefix('/').unwrap_or(after);
        let keep = text.len() - rest.len();
        loop {
            let name = rest.strip_prefix('/').unwrap_or(rest);
            if !name
                .as_bytes()
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"antml:"))
            {
                break;
            }
            rest = &name[6..];
            if rest.is_empty() || rest.starts_with(['<', '>']) {
                break;
            }
            if start < keep {
                out.push_str(&text[start..keep]);
            }
            start = text.len() - rest.len();
        }
    }
    if start == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[start..]);
    Cow::Owned(out)
}

// Characters assigned after the reference Python Unicode version have
// no composition or combining class there. Keep them as NFC boundaries.
static NEW_CHARS: &[u8] = include_bytes!("new_chars.bin");

fn newer(c: char) -> bool {
    let key = c as u32;
    let ranges = NEW_CHARS.as_chunks::<8>().0;
    let i = ranges.partition_point(|r| u32::from_le_bytes([r[4], r[5], r[6], r[7]]) <= key);
    ranges
        .get(i)
        .is_some_and(|r| u32::from_le_bytes([r[0], r[1], r[2], r[3]]) <= key)
}

/// Text that cleaning leaves as it is.
fn plain(text: &str) -> bool {
    text.bytes()
        .all(|b| matches!(b, b'\t' | b'\n' | b' '..=b'~'))
}

pub(super) fn prepare(text: &str) -> Cow<'_, str> {
    let raw = namespaces(text);
    if plain(&raw) {
        return raw;
    }
    let mut out = String::with_capacity(raw.len());
    let mut thai = false;
    let mut rest = &*raw;
    while !rest.is_empty() {
        // NFC can change an ASCII character only through a mark right after
        // it. So it runs on each stretch of other characters, with the one
        // ASCII character before it, and the rest is copied.
        let other = rest.bytes().position(|b| !b.is_ascii());
        let (ascii, tail) = rest.split_at(other.map_or(rest.len(), |i| i.saturating_sub(1)));
        if plain(ascii) {
            out.push_str(ascii);
            thai &= ascii.is_empty();
        } else {
            ascii.chars().for_each(|c| append(&mut out, &mut thai, c));
        }
        let mut after = tail.char_indices().skip(1);
        let end = after.find(|(_, c)| c.is_ascii());
        let (stretch, next) = tail.split_at(end.map_or(tail.len(), |(i, _)| i));
        let mut start = 0;
        for (i, c) in stretch
            .char_indices()
            .filter(|&(_, c)| !c.is_ascii() && newer(c))
        {
            let known = stretch[start..i].nfc();
            known.for_each(|c| append(&mut out, &mut thai, c));
            append(&mut out, &mut thai, c);
            start = i + c.len_utf8();
        }
        let known = stretch[start..].nfc();
        known.for_each(|c| append(&mut out, &mut thai, c));
        rest = next;
    }
    Cow::Owned(out)
}

/// Adds one normalized character. `thai`: the last one can fuse with the next.
fn append(out: &mut String, thai: &mut bool, c: char) {
    if c.is_control() && !matches!(c, '\0' | '\t' | '\n') {
        return;
    }
    let fold = *thai && c == '\u{e32}';
    *thai = c == '\u{e4d}';
    match c {
        _ if fold => {
            out.pop();
            out.push('\u{e33}');
        }
        '\u{e000}'..='\u{f8ff}' => (),
        '\u{fdd0}'..='\u{fdd6}' => out.push(char::from_u32(c as u32 - 0xfdd0 + 0xe000).unwrap()),
        '\0'
        | '\u{a0}'
        | '\u{1680}'
        | '\u{2000}'..='\u{200a}'
        | '\u{2028}'
        | '\u{2029}'
        | '\u{202f}'
        | '\u{205f}' => out.push(' '),
        _ => out.push(c),
    }
}

const WORD: u8 = 0;
const PUNCT: u8 = 3;
const HARD: u8 = 4; // letter, number and punctuation sub-runs
const STRAY: u8 = 7;
const STRAY_MARK: u8 = 8;
const BORDER: u8 = 16;
const SELECTOR: u8 = 32;
const UPPER: u8 = 64;
static CLASSES: &[u8; 65536] = include_bytes!("classes.bin");

fn flags(c: char) -> u8 {
    CLASSES.get(c as usize).copied().unwrap_or(HARD)
}

#[derive(Clone, Copy, Default)]
struct Run<'a> {
    kind: u8,
    body: &'a str,
}

fn runs(mut text: &str) -> impl Iterator<Item = Run<'_>> {
    std::iter::from_fn(move || {
        let mut it = text.char_indices();
        let (_, first) = it.next()?;
        let f = flags(first);
        let mut kind = f & 7;
        if kind == WORD && f & STRAY_MARK != 0 {
            kind = STRAY;
        }
        let mut end = text.len();
        for (i, c) in it {
            let f = flags(c);
            if f & 7 == kind
                || (kind == STRAY && f & 7 == WORD && f & STRAY_MARK != 0)
                || (kind >= HARD && kind != STRAY && f & SELECTOR != 0)
            {
                continue;
            }
            end = i;
            break;
        }
        let body;
        (body, text) = text.split_at(end);
        Some(Run { kind, body })
    })
}

fn upper(c: char) -> bool {
    flags(c) & UPPER != 0
}

fn border(c: char) -> bool {
    flags(c) & BORDER != 0
}

pub(super) fn mark(body: &str, tiles: &mut impl Stream) {
    let mut runs = runs(body).peekable();
    let mut prev = Run::default();
    let mut before_quote = false;
    let mut seam = false;
    let mut prev_eow = false;
    while let Some(Run { kind, body }) = runs.next() {
        let next = runs.peek().copied().unwrap_or(Run {
            kind: HARD,
            body: "",
        });
        let follows = matches!(next.kind, WORD | STRAY);
        let first = body.chars().next().unwrap();
        let last = body.chars().next_back().unwrap();
        let right = kind == PUNCT || border(last);
        let fused = prev.kind == STRAY;
        let (bow, eow) = match kind {
            WORD => {
                let suffix = prev.body == "'"
                    && !before_quote
                    && matches!(body, "s" | "t" | "d" | "m" | "ll" | "re" | "ve");
                (!fused && !suffix, true)
            }
            STRAY => (true, next.kind != WORD),
            _ => (
                (kind == PUNCT || border(first))
                    && prev.body.ends_with(' ')
                    && !(body == "'" && follows),
                right && next.body.starts_with(' ') && !next.body.starts_with("  "),
            ),
        };

        // Defer a single space after EOW until we know whether a BOW
        // absorbs it. A shift marker between those two still allows it.
        if seam && !bow {
            tiles.push(' ');
        }
        let held = body == " " && prev_eow;
        // A whole word's count depends on nothing but its text.
        let known = bow && kind == WORD && tiles.word(body);
        if bow && kind != WORD {
            tiles.edge();
        }
        let shift =
            !known && kind == WORD && !fused && upper(first) && !body.chars().skip(1).any(upper);
        if shift {
            tiles.push(SHIFT);
        }
        if bow && !known {
            tiles.push(BOW);
        }
        if !held && !known {
            for c in body.chars() {
                if shift && !matches!(c, 'İ' | 'ẞ' | 'ϴ') {
                    for lower in c.to_lowercase() {
                        tiles.push(lower);
                    }
                } else {
                    tiles.push(c);
                }
            }
        }
        if eow && !known {
            tiles.push(EOW);
            tiles.edge();
        }
        seam = held;
        prev_eow = eow;
        before_quote = prev.kind == PUNCT || prev.body.ends_with(border);
        prev = Run { kind, body };
    }
    if seam {
        tiles.push(' ');
    }
}
