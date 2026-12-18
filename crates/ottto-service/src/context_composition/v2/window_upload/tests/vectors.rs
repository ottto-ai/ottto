//! Shared session-day POST fixtures, captured before compression.
use super::*;
use crate::context_counter::{CallStatus, Usage};

const START: i64 = 1_797_501_600_000; // 2026-12-17
const TODAY: i64 = START / DAY + 2;

fn measured(w: &mut Window, at: i64, model: &str, input: u64) {
    w.reply_starts(Some(at), Some(model));
    w.measured(Usage {
        input: Some(input),
        ..Default::default()
    });
}

fn read_key(extension: &str) -> Key {
    Key(
        "file_tool".into(),
        Some("Read".into()),
        None,
        Some(extension.into()),
    )
}

fn whole(w: &mut Window) {
    w.tool_list([("Read".into(), 600), ("Bash".into(), 1100)]);
    measured(w, START, "model-a", 100);
    let read = read_key("rs");
    w.tool_result([(read, 32)], CallStatus::Ok, None, false, 0);
    measured(w, START + 1000, "model-a", 140);
    let shell = Key(
        "shell_read".into(),
        Some("Bash".into()),
        Some("cat".into()),
        None,
    );
    w.tool_result([(shell, 80)], CallStatus::Failed, Some(120), false, 0);
    measured(w, START + 2000, "model-a", 220);
    let image = read_key("other");
    w.tool_result([(image, 1300)], CallStatus::Ok, None, false, 1);
    measured(w, START - 3_600_000, "model-a", 1520);
    w.suspect_request();
}

fn split(w: &mut Window) {
    // Two rows per window, then one more opening crosses the 5,000-row bound.
    w.tool_list([("Read".into(), 600)]);
    for i in 0..2500 {
        let at = START + i * 3000;
        measured(w, at, "model-a", 100);
        let read = read_key("md");
        w.tool_result([(read, 20)], CallStatus::Ok, None, false, 0);
        measured(w, at + 1000, "model-a", 120);
        w.compacted(None, Some(at + 2000));
    }
    measured(w, START + 7_500_000, "model-a", 100);
}

fn masked(w: &mut Window) {
    w.tool_list([
        ("Read".into(), 600),
        ("alpha".into(), 20),
        ("beta".into(), 30),
    ]);
    measured(w, START, "model-a", 100);
    for name in ["alpha", "beta"] {
        let key = Key("addon".into(), Some(name.into()), None, None);
        w.tool_result([(key, 10)], CallStatus::Ok, None, false, 0);
    }
    let read = read_key("none");
    w.tool_result([(read, 30)], CallStatus::Ok, None, false, 0);
    measured(w, START + 1000, "example.txt", 150);
}

fn two_units(w: &mut Window) {
    let midnight = (TODAY - 1) * DAY;
    measured(w, midnight - 1000, "model-a", 100);
    w.entered(Key::part("by_you"), 20);
    measured(w, midnight + 1000, "model-b", 120);
}

fn sent(name: &str, labels: bool, fill: fn(&mut Window)) -> Relay {
    let mut example = Example::new(|r| {
        r.session = name.into();
        r.generation = 3_703_478_580_823_859_201;
        r.units.clear();
        let mut window = Window::default();
        fill(&mut window);
        window.close();
        for sums in window.drain() {
            r.units.insert(sums.day, (7, sums));
        }
    });
    example.now = OffsetDateTime::from_unix_timestamp(TODAY * 86400).unwrap();
    example.relay.live = Some(Hint {
        labels,
        ..hint("a", TODAY)
    });
    example.pass(false);
    assert_eq!(example.relay.bodies.len(), 1, "{name}");
    example.relay
}

#[test]
fn session_day_post_bytes_match_shared_bodies() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/context_counter/bodies");
    let mut missing = Vec::new();
    for (name, labels, fill) in [
        ("whole", true, whole as fn(&mut Window)),
        ("split", true, split),
        ("masked", false, masked),
        ("two_units", true, two_units),
    ] {
        let relay = sent(name, labels, fill);
        if let Ok(expected) = std::fs::read(dir.join(format!("{name}.json"))) {
            assert!(relay.last_body == expected, "{name}");
            continue;
        }
        missing.push(name);
        for (n, bytes) in gzip(&relay.last_body).unwrap().chunks(1500).enumerate() {
            eprintln!("fixture/{name}/{n}/{}", STANDARD.encode(bytes));
        }
    }
    assert!(missing.is_empty(), "missing POST fixtures {missing:?}");
}
