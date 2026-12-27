use super::{holds_ingest_key_start, holds_key};
use serde_json::Value;

fn cases() -> Value {
    serde_json::from_str(include_str!("../../../../fixtures/key_shapes_v1.json"))
        .expect("shared cases")
}

fn texts(cases: &Value, list: &str) -> Vec<String> {
    serde::Deserialize::deserialize(&cases[list]).expect("a list of texts")
}

/// A key as the shared file describes it, made here so that the repository
/// holds none. `seed` walks a fixed sequence: varied signs, the same on every run.
fn made_key(cases: &Value, kind: &Value, seed: &mut u64) -> String {
    let mut part = |spec: &Value| {
        let alphabet = &cases["alphabets"][spec["alphabet"].as_str().expect("alphabet")];
        let signs = alphabet.as_str().expect("signs").as_bytes();
        (0..spec["length"].as_u64().expect("length"))
            .map(|_| {
                *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                signs[(*seed >> 33) as usize % signs.len()] as char
            })
            .collect::<String>()
    };
    let shortest = kind["shortest"].as_u64().expect("shortest") as usize;
    loop {
        let mut body = kind["fixed"].as_str().unwrap_or_default().to_string() + &part(kind);
        if let Some(then) = kind.get("then") {
            body = body + "." + &part(then);
        }
        let marked = body[..shortest]
            .bytes()
            .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase());
        if marked || kind["digit_or_capital"].as_bool() != Some(true) {
            return kind["start"].as_str().expect("start").to_string() + &body;
        }
    }
}

#[test]
fn a_made_up_key_is_found_whole_and_cut_short_in_every_place() {
    let cases = cases();
    let places = texts(&cases, "places");
    let mut seed = 20_261_226;
    for kind in cases["kinds"].as_array().expect("kinds") {
        let key = made_key(&cases, kind, &mut seed);
        let start = kind["start"].as_str().expect("start");
        let shortest = start.len() + kind["shortest"].as_u64().expect("shortest") as usize;
        for end in shortest..=key.len() {
            for place in &places {
                assert!(
                    holds_key(&place.replace("{}", &key[..end])),
                    "{start} at {end} in {place}"
                );
            }
        }
        assert!(!holds_key(&key[..shortest - 1]), "{start} one sign short");
    }
}

#[test]
fn other_texts_that_are_found_and_ordinary_names_that_are_kept() {
    let cases = cases();
    for (list, expected) in [("found", true), ("kept", false)] {
        for text in texts(&cases, list) {
            assert_eq!(holds_key(&text), expected, "{text}");
        }
    }
    assert!(!holds_key(""));
}

/// [privacy] Every `otel_` in the text must go on as an ordinary name.
#[test]
fn an_ordinary_open_telemetry_name_is_no_key_start() {
    for (text, held) in [
        ("otel_exporter", false),
        ("otel_collector/src/otel_feeder.rs", false),
        ("hotel_booking", false),
        ("otel_0123abcg", false),
        ("otel_\u{212a}", false),
        ("open telemetry", false),
        ("otel_", true),
        ("otel_4318", true),
        ("otel_feed", true),
        ("otel_feed/readme.md", true),
        ("otel_0123abcdg", true),
        ("otel_exporter/otel_4318", true),
        ("hotel_4318", true),
        ("otel_\u{e9}t\u{e9}", true),
    ] {
        assert_eq!(holds_ingest_key_start(&text.to_lowercase()), held, "{text}");
        for name in [text.to_string(), text.to_uppercase()] {
            let sent = crate::context_footprint::safe_text(&name, 128);
            assert_eq!(sent.is_none(), held, "{name}");
            assert_eq!(
                !crate::composition_kinds::shell::is_plain_path(&name),
                held,
                "{name}"
            );
        }
    }
}

/// [resource] Ten thousand titles, names and paths are checked in well under
/// two seconds.
#[test]
fn ten_thousand_titles_names_and_paths_are_checked_quickly() {
    let cases = cases();
    let mut titles = texts(&cases, "kept");
    titles.extend(texts(&cases, "found"));
    titles.extend((0..60).map(|n| match n % 3 {
        0 => format!("docs/list_pages_{n}"),
        1 => format!("frontend/src/components/table/ColumnHeader{n}.test.tsx"),
        _ => format!("review-notes-{n}"),
    }));
    let started = std::time::Instant::now();
    let found = (0..10_000)
        .filter(|turn| holds_key(&titles[turn % titles.len()]))
        .count();
    let elapsed = started.elapsed();
    println!("key shapes: 10000 texts in {elapsed:?}, {found} found");
    assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
}
