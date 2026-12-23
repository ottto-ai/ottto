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
        labels_on_since: labels.then_some(0),
        ..hint("a", TODAY)
    });
    example.pass(false);
    assert_eq!(example.relay.bodies.len(), 1, "{name}");
    example.relay
}

#[test]
fn session_day_post_bytes_match_shared_bodies() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/context_counter/bodies");
    for (name, labels, fill) in [
        ("whole", true, whole as fn(&mut Window)),
        ("split", true, split),
        ("masked", false, masked),
        ("two_units", true, two_units),
    ] {
        let relay = sent(name, labels, fill);
        let expected = std::fs::read(dir.join(format!("{name}.json"))).unwrap();
        // Keep diagnostics bounded for the 5,001-row fixture.
        let actual = &relay.last_body;
        assert_eq!(actual.len(), expected.len(), "{name} byte length");
        if let Some(index) = actual.iter().zip(&expected).position(|(a, b)| a != b) {
            panic!("{name} differs at byte {index}");
        }
    }
}

// The command tables are local to fixed_command. Read their string literals
// so additions are detected too, without exposing a production test API.
fn command_table(declaration: &str) -> String {
    let source = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/composition_kinds/names.rs"
    ));
    let (_, table) = source.split_once(declaration).unwrap();
    table
        .split('"')
        .nth(1)
        .unwrap()
        .lines()
        .map(|line| line.trim_start().trim_end_matches('\\'))
        .collect()
}

#[test]
fn session_day_lists_match_sender() {
    use crate::composition_kinds::family::CONNECTORS;
    use crate::composition_kinds::names::command_name;
    use crate::context_composition::v2::file::{file_type, FILE_TYPES};
    use crate::upload_policy::WINDOW_BUILTINS;

    let lists: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/context_counter/lists.json"
    )))
    .unwrap();
    let mut file_types: Vec<Box<str>> = FILE_TYPES
        .split_ascii_whitespace()
        .map(Into::into)
        .collect();
    file_types.extend([file_type(Some("sample.unlisted")), file_type(None)]);
    let mut commands: Vec<Box<str>> = command_table("const COMMANDS:")
        .split_ascii_whitespace()
        .map(Into::into)
        .collect();
    commands.extend(
        command_table("const SUBCOMMANDS:")
            .split('|')
            .map(Box::<str>::from),
    );
    commands.extend([command_name("git unlisted"), command_name("gh unlisted")]);
    let connectors: Vec<_> = CONNECTORS
        .iter()
        .map(|(id, name, part, patterns)| {
            json!({"id": id, "name": name, "part": part, "match": patterns})
        })
        .collect();
    // The command column and the tool column have one shared spelling.
    let overlaps: Vec<_> = commands
        .iter()
        .map(AsRef::as_ref)
        .filter(|name| crate::composition_kinds::is_provider(name))
        .collect();
    assert_eq!(overlaps, ["playwright"]);
    let relay = sent("whole", true, whole);
    assert_eq!(
        lists,
        json!({
            "contract": relay.bodies[0]["contract"],
            "file_types": file_types,
            "commands": commands,
            "builtin_skills": crate::composition_kinds::names::BUILTIN_SKILLS,
            "connectors": connectors,
            "builtin_tools": WINDOW_BUILTINS.split_ascii_whitespace().collect::<Vec<_>>(),
        })
    );
}

fn send_day(session: &str, sums: DaySums, token_types: bool) -> Example {
    let mut example = Example::new(|r| {
        r.session = session.into();
        r.generation = 3_703_478_580_823_859_201;
        r.units = BTreeMap::from([(sums.day, (7, sums))]);
    });
    example.now = OffsetDateTime::from_unix_timestamp(TODAY * 86400).unwrap();
    example.relay.live = Some(Hint {
        token_types,
        ..hint("a", TODAY)
    });
    example.pass(false);
    assert_eq!(example.relay.bodies.len(), 1);
    example
}

#[test]
fn saved_types_leave_original_post_bytes_unchanged_without_both_conditions() {
    let mut window = Window::default();
    whole(&mut window);
    window.close();
    let mut sums = window.drain().pop().unwrap();
    let measured = DaySums {
        day: sums.day,
        types: vec![(
            START,
            vec![
                (
                    Key::part("opening"),
                    Some("model-a".into()),
                    [1, 2, 3, 4, 5],
                ),
                (Key::part("not_placed"), None, [0, 0, 0, 6, 0]),
            ],
        )],
        ..Default::default()
    };
    let expected = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/context_counter/bodies/whole.json"
    ));
    let mut old = json!(sums);
    old.as_object_mut().unwrap().remove("type_rules");
    let mut mixed: DaySums = serde_json::from_value(old).unwrap();
    mixed.merge(&measured);
    assert!(!mixed.counted_by_type());
    sums.merge(&measured);
    assert!(sums.counted_by_type());
    for (day, flag) in [(sums, false), (mixed, true)] {
        let mut example = send_day("whole", day, flag);
        assert_eq!(example.relay.last_body.as_slice(), expected);
        example.relay.live.as_mut().unwrap().token_types = true;
        example.pass(false);
        assert_eq!(example.relay.bodies.len(), 1);
    }
}

#[test]
fn token_types_match_shared_body_including_uncarried_output_and_unplaced_input() {
    let mut window = Window::default();
    window.reply_starts(Some(START), Some("model-a"));
    window.measured(Usage {
        types: Some([10, 20, 30, 40]),
        ..Default::default()
    });
    // No item explains the ten added tokens. Nothing carries the final reply.
    window.reply_starts(Some(START + 1000), Some("model-a"));
    window.measured(Usage {
        types: Some([100, 0, 0, 10]),
        output: Some(17),
        ..Default::default()
    });
    window.tool_result([(read_key("other"), 0)], CallStatus::Ok, None, false, 1);
    window.close();
    let example = send_day("token-types", window.drain().pop().unwrap(), true);
    let expected = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/context_counter/bodies/token_types.json"
    ));
    assert_eq!(example.relay.last_body.as_slice(), expected);
    let rows = example.relay.bodies[0]["units"][0]["rows"]
        .as_array()
        .unwrap();
    assert_eq!(rows.len(), 4);
    assert!(rows.iter().all(|row| row.as_array().unwrap().len() == 22));
    assert!(example.ack().windows.values().next().unwrap().token_types);
}
