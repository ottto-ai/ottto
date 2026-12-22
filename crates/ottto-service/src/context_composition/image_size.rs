//! Inline image estimates from the Anthropic vision and OpenAI images-vision guides.
use base64::{engine::general_purpose::STANDARD, Engine as _};

#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct Images {
    pub(super) count: u64,
    pub(super) tokens: u64,
}

impl Images {
    pub(super) fn add(&mut self, tokens: u64) {
        self.count += 1;
        self.tokens = self.tokens.saturating_add(tokens);
    }
}

#[derive(Clone, Copy)]
pub(super) enum ImageRule {
    Claude(bool),
    Codex,
    Fallback(u64),
}

impl ImageRule {
    pub(super) fn claude(model: Option<&str>) -> Self {
        let id = model
            .unwrap_or_default()
            .split(['@', '['])
            .next()
            .unwrap_or_default();
        let mut version = id
            .split_once("claude-")
            .into_iter()
            .flat_map(|(_, suffix)| suffix.split(['-', '.']))
            .filter(|s| s.len() <= 2)
            .filter_map(|s| s.parse::<u32>().ok());
        match version.next() {
            Some(major) => Self::Claude((major, version.next().unwrap_or(0)) >= (4, 7)),
            None => Self::Fallback(520),
        }
    }

    pub(super) fn codex(model: Option<&str>) -> Self {
        let mut parts = model.unwrap_or_default().split(['-', '.']);
        match (parts.next(), parts.next()) {
            (Some("gpt"), Some("6")) => Self::Codex,
            _ => Self::Fallback(1040),
        }
    }

    pub(super) fn tokens(self, data: Option<&str>, url: Option<&str>, detail: Option<&str>) -> u64 {
        let fallback = match self {
            Self::Fallback(n) => return n,
            Self::Claude(_) => 520,
            Self::Codex => 1040,
        };
        let body = data.or_else(|| {
            let url = url?.strip_prefix("data:")?;
            let comma = url
                .bytes()
                .take(256 - "data:".len())
                .position(|b| b == b',')?;
            url[..comma]
                .ends_with(";base64")
                .then_some(&url[comma + 1..])
        });
        let Some(body) = body else { return fallback };
        let n = body.len().min(32 * 1024) / 4 * 4;
        STANDARD
            .decode(&body.as_bytes()[..n])
            .ok()
            .and_then(|b| dims(&b))
            .and_then(|(w, h)| self.size(w.max(h), w.min(h), detail))
            .unwrap_or(fallback)
    }

    fn size(self, long: u64, short: u64, detail: Option<&str>) -> Option<u64> {
        if short == 0 {
            return None;
        }
        if let Self::Claude(high) = self {
            let (edge, cap) = if high { (2576, 4784) } else { (1568, 1568) };
            // Largest fitting long side, rounding the other to even on ties.
            let patches = |l: u64| {
                let s = ((short * l) as f64 / long as f64).round_ties_even() as u64;
                l.div_ceil(28) * s.max(1).div_ceil(28)
            };
            let (mut lo, mut hi) = (1, long.min(edge));
            while lo < hi {
                let mid = (lo + hi).div_ceil(2);
                if patches(mid) <= cap {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            return Some(patches(lo));
        }
        let edge = match detail.unwrap_or("auto") {
            "low" => 512,
            "auto" | "original" | "high" => 65535,
            _ => return None,
        };
        let w = long.min(edge);
        let h = (short * w / long).max(1);
        let patches = |w: u64, h: u64| w.div_ceil(32) * h.div_ceil(32);
        let mut count = patches(w, h);
        // High detail shrinks to the tighter whole-patch axis.
        if detail == Some("high") && count > 2500 {
            let scale = (2500.0 / (w * h) as f64).sqrt();
            let fit = |x: u64| (x as f64 * scale).floor() * 32.0 / x as f64;
            let shrink = fit(w).min(fit(h));
            count = patches((w as f64 * shrink) as u64, (h as f64 * shrink) as u64);
        }
        (1..=30000)
            .contains(&count)
            .then_some((count * 6).div_ceil(5))
    }
}

fn dims(b: &[u8]) -> Option<(u64, u64)> {
    let be = |i: usize| Some((u64::from(*b.get(i)?) << 8) | u64::from(*b.get(i + 1)?));
    let le = |i: usize, n: usize| {
        b.get(i..i + n)
            .map(|s| s.iter().rev().fold(0u64, |v, x| v << 8 | u64::from(*x)))
    };
    if b.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR") {
        return Some((be(16)? << 16 | be(18)?, be(20)? << 16 | be(22)?));
    }
    if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        return Some((le(6, 2)?, le(8, 2)?));
    }
    if b.starts_with(b"RIFF") && b.get(8..12)? == b"WEBP" {
        if le(4, 4)? < 12 + le(16, 4)? {
            return None;
        }
        return match b.get(12..16)? {
            b"VP8X" if le(16, 4)? == 10 => Some((le(24, 3)? + 1, le(27, 3)? + 1)),
            b"VP8L" if le(16, 4)? >= 5 && *b.get(20)? == 0x2f => {
                let v = le(21, 4)?;
                Some((1 + (v & 16383), 1 + ((v >> 14) & 16383)))
            }
            b"VP8 " if le(16, 4)? >= 10 && b.get(23..26)? == b"\x9d\x01*" => {
                Some((le(26, 2)? & 16383, le(28, 2)? & 16383))
            }
            _ => None,
        };
    }
    let mut i = 2;
    while b.starts_with(b"\xff\xd8") && *b.get(i)? == 0xff {
        match *b.get(i + 1)? {
            0xff => i += 1,
            0x01 | 0xd0..=0xd7 => i += 2,
            0 | 0xd8..=0xda => return None,
            m => {
                let len = be(i + 2)? as usize;
                if len < 2 {
                    return None;
                }
                let segment = b.get(i + 2..i + 2 + len)?;
                if matches!(m, 0xc0..=0xcf) && !matches!(m, 0xc4 | 0xc8 | 0xcc) {
                    let components = usize::from(*segment.get(7)?);
                    if components == 0 || len != 8 + 3 * components {
                        return None;
                    }
                    return Some((be(i + 7)?, be(i + 5)?));
                }
                i += 2 + len;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests;
