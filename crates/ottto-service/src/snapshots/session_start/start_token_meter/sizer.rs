//! Local item sizes. Only exact counts can populate a Codex start or its spans.

use std::ops::Range;

pub(crate) const CHARS_PER_TOKEN: usize = 4;
pub(crate) const IMAGE_NOMINAL_TOKENS: u64 = 1300;
// Bound tokenizer work across many short pieces as well as the separate
// per-piece scratch limit. Length estimation never truncates the input.
const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    Codex,
    Claude,
    Unknown,
}

pub(crate) enum Item<'a> {
    Start(&'a str, &'a [Range<usize>]),
    Reply(&'a str),
    Attachment(&'a str),
    /// Already joined or reconstructed by a length-only reader.
    Characters(usize),
    Image {
        width: u32,
        height: u32,
        detail: Option<&'a str>,
    },
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Method {
    O200kBaseV1,
    ImageV1,
    LengthV1,
    #[expect(dead_code, reason = "reserved for isolated measurements")]
    Measured,
    #[expect(dead_code, reason = "reserved for aggregates of multiple methods")]
    Mixed,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Quality {
    Exact,
    Estimated,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    LengthOnly,
    UnknownFamily,
    NominalImage,
    MissingDimensions,
    TextOverBound,
    MeterUnavailable,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Size {
    pub(crate) tokens: u64,
    pub(crate) quality: Quality,
    pub(crate) method: Method,
    pub(crate) reason: Option<Reason>,
    pub(super) within: Vec<u64>,
}

fn length(chars: usize, reason: Reason) -> Size {
    Size {
        tokens: chars.div_ceil(CHARS_PER_TOKEN) as u64,
        quality: Quality::Estimated,
        method: Method::LengthV1,
        reason: Some(reason),
        within: Vec::new(),
    }
}

pub(crate) fn nominal_image(family: Family) -> u64 {
    size(
        family,
        Item::Image {
            width: 0,
            height: 0,
            detail: None,
        },
    )
    .tokens
}

/// Uses the caller's page lend only. A composition reader can lend its
/// existing worker slot around the synchronous read using the same API.
pub(crate) fn size(family: Family, item: Item<'_>) -> Size {
    let (text, spans) = match item {
        Item::Characters(chars) => return length(chars, Reason::LengthOnly),
        Item::Image {
            width,
            height,
            detail,
        } => {
            // The nominal rule is independent of resolution and detail.
            let reason = match (width, height, detail) {
                (0, _, _) | (_, 0, _) => Reason::MissingDimensions,
                _ => Reason::NominalImage,
            };
            return Size {
                tokens: IMAGE_NOMINAL_TOKENS,
                quality: Quality::Estimated,
                method: Method::ImageV1,
                reason: Some(reason),
                within: Vec::new(),
            };
        }
        Item::Start(text, spans) => (text, spans),
        Item::Reply(text) | Item::Attachment(text) => (text, &[][..]),
    };
    size_text(TextSource::Item(family), text, spans)
}

// Only the session-start meter can select the existing request-one contract.
// Even Item::Start takes the normal whole-text limit through size().
pub(super) enum TextSource {
    Item(Family),
    ExistingCodexStart,
}

pub(super) fn size_text(source: TextSource, text: &str, spans: &[Range<usize>]) -> Size {
    let family = match source {
        TextSource::Item(family) => family,
        TextSource::ExistingCodexStart => Family::Codex,
    };
    if family != Family::Codex {
        super::LENT.with(|lent| {
            if let Some(slot) = lent.borrow_mut().as_mut() {
                slot.discard_counter();
            }
        });
    }
    let reason = if matches!(source, TextSource::Item(_)) && text.len() > MAX_TEXT_BYTES {
        crate::local_resource_diagnostics::start_tokens::sizer_over_bound(family);
        Reason::TextOverBound
    } else {
        match family {
            Family::Unknown => Reason::UnknownFamily,
            Family::Claude => Reason::LengthOnly,
            Family::Codex => {
                if let Some((tokens, within)) = super::o200k(text, spans) {
                    return Size {
                        tokens,
                        quality: Quality::Exact,
                        method: Method::O200kBaseV1,
                        reason: None,
                        within,
                    };
                }
                Reason::MeterUnavailable
            }
        }
    };
    length(text.chars().count(), reason)
}

#[cfg(test)]
mod tests;
