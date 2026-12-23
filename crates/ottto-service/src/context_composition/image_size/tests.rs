//! Provider examples, input bounds and header robustness.
use super::{dims, ImageRule, STANDARD};
use crate::context_composition::tests::PNG;
use base64::Engine as _;

fn gif(w: u16, h: u16) -> String {
    STANDARD.encode([b"GIF89a".as_slice(), &w.to_le_bytes(), &h.to_le_bytes()].concat())
}

#[test]
fn claude_examples_and_half_pixel_ties() {
    for (w, h, old, new) in [
        (200, 200, 64, 64),
        (1000, 1000, 1296, 1296),
        (1092, 1092, 1521, 1521),
        (1920, 1080, 1560, 2691),
        (2000, 1500, 1564, 3888),
        (3840, 2160, 1560, 4784),
        (1075, 1520, 1551, 2145),
        (5152, 1121, 728, 1840),
    ] {
        for body in [gif(w, h), gif(h, w)] {
            for (high, expected) in [(false, old), (true, new)] {
                assert_eq!(
                    ImageRule::Claude(high).tokens(Some(&body), None, None),
                    expected,
                    "{w}x{h}"
                );
            }
        }
    }
}

#[test]
fn numeric_model_tiers_and_fallbacks() {
    let body = gif(1920, 1080);
    let estimate = |rule: ImageRule| rule.tokens(Some(&body), None, None);
    for (id, expected) in [
        ("claude-opus-5-5", 2691),
        ("claude-fable-5-2", 2691),
        ("claude-next-6-0", 2691),
        ("claude-opus-4-7", 2691),
        ("claude-sonnet-4-10", 2691),
        ("claude-opus-5", 2691),
        ("claude-opus-4-6", 1560),
        ("claude-opus-4-20250514", 1560),
        ("claude-sonnet-4-5-20250929", 1560),
        ("claude-3-5-sonnet-20241022", 1560),
        ("us.anthropic.claude-opus-4-6-v1:0", 1560),
    ] {
        for suffix in ["", "@20260101", "[1m]", "@20260101[1m]"] {
            assert_eq!(
                estimate(ImageRule::claude(Some(&format!("{id}{suffix}")))),
                expected
            );
        }
    }
    for model in [None, Some("unknown"), Some("claude-unknown")] {
        assert_eq!(estimate(ImageRule::claude(model)), 520);
        assert_eq!(estimate(ImageRule::codex(model)), 1040);
    }
    assert_eq!(estimate(ImageRule::codex(Some("gpt-60"))), 1040);
}

#[test]
fn codex_details_and_rejection_limits() {
    for model in ["gpt-6-astra", "gpt-6.1-sol"] {
        let rule = ImageRule::codex(Some(model));
        let body = gif(2048, 2048);
        for (detail, expected) in [
            (None, 4916),
            (Some("auto"), 4916),
            (Some("original"), 4916),
            (Some("high"), 3000),
            (Some("low"), 308),
            (Some("other"), 1040),
        ] {
            assert_eq!(rule.tokens(Some(&body), None, detail), expected);
        }
        for (w, h, expected) in [
            (1024, 1024, 1229),
            (4096, 512, 2458),
            (6400, 4800, 36000),
            (6401, 4800, 1040),
        ] {
            assert_eq!(rule.tokens(Some(&gif(w, h)), None, None), expected);
        }
        let mut png = STANDARD.decode(PNG).unwrap();
        png[16..24].fill(255);
        assert_eq!(rule.tokens(Some(&STANDARD.encode(&png)), None, None), 1040);
        png[20..24].copy_from_slice(&65536u32.to_be_bytes());
        assert_eq!(rule.tokens(Some(&STANDARD.encode(&png)), None, None), 2458);
    }
}

const JPEG: &[u8] = b"\xff\xd8\xff\xe1\0\x04ab\xff\xff\xc0\0\x0b\x08\0\x64\0\xc8\x01\x01\x11\0";

#[test]
fn only_inline_bounded_prefixes_are_decoded() {
    let rule = ImageRule::Claude(true);
    assert_eq!(
        rule.tokens(None, Some(&format!("data:image/png;base64,{PNG}")), None),
        64
    );
    for url in [
        "https://example.org/image",
        PNG,
        "data:image/png;base64",
        "data:,abcd",
        &format!("data:{}é;base64,{PNG}", "x".repeat(250)),
    ] {
        assert_eq!(rule.tokens(None, Some(url), None), 520);
    }
    for data in ["", "xxxx", r"\/9j\/", &"\\".repeat(65536)] {
        assert_eq!(rule.tokens(Some(data), None, None), 520);
    }
    let mut jpeg = JPEG.to_vec();
    for marker in [0xda, 0xd9] {
        jpeg[3] = marker;
        assert_eq!(dims(&jpeg), None);
    }
    jpeg[3] = 0xe1;
    for length in [0, 1, 255] {
        jpeg[5] = length;
        assert_eq!(dims(&jpeg), None);
    }
    let mut huge = b"\xff\xd8\xff\xe1\xa0\0".to_vec();
    huge.resize(40964, 0);
    huge.extend_from_slice(&JPEG[8..]);
    assert_eq!(dims(&huge), Some((200, 100)));
    assert_eq!(rule.tokens(Some(&STANDARD.encode(huge)), None, None), 520);
    let mut prefix = STANDARD.decode(PNG).unwrap();
    prefix.resize(24576, 0);
    let body = STANDARD.encode(prefix) + "!!!!";
    assert_eq!(rule.tokens(Some(&body), None, None), 64);
}

fn exercise(header: &[u8], signature: usize) {
    assert_eq!(dims(header), Some((200, 100)));
    let check = |bytes: &[u8]| {
        let encoded = STANDARD.encode(bytes);
        for (rule, max) in [(ImageRule::Claude(true), 4784), (ImageRule::Codex, 36000)] {
            assert!((1..=max).contains(&rule.tokens(Some(&encoded), None, None)));
        }
    };
    check(header);
    for n in 0..header.len() {
        assert_eq!(dims(&header[..n]), None);
        check(&header[..n]);
    }
    let mut seed = 0x5192u32;
    for n in 0..256 {
        let mut bytes = vec![0; n];
        for b in &mut bytes {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (seed >> 24) as u8;
        }
        check(&bytes);
        if n >= signature {
            bytes[..signature].copy_from_slice(&header[..signature]);
            check(&bytes);
        }
    }
}

#[test]
fn png_headers() {
    exercise(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\xc8\0\0\0\x64", 16);
}

#[test]
fn gif_headers() {
    exercise(b"GIF87a\xc8\0\x64\0", 6);
}

#[test]
fn jpeg_headers() {
    exercise(JPEG, 2);
}

#[test]
fn webp_lossy_headers() {
    exercise(
        b"RIFF\x16\0\0\0WEBPVP8 \x0a\0\0\0\0\0\0\x9d\x01*\xc8\0\x64\0",
        26,
    );
}

#[test]
fn webp_lossless_headers() {
    exercise(b"RIFF\x12\0\0\0WEBPVP8L\x05\0\0\0\x2f\xc7\xc0\x18\0", 21);
}

#[test]
fn webp_extended_headers() {
    exercise(
        b"RIFF\x16\0\0\0WEBPVP8X\x0a\0\0\0\0\0\0\0\xc7\0\0\x63\0\0",
        24,
    );
}
