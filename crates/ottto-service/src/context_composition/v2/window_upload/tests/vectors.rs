//! Shared session-day POST fixtures, captured before compression.
use super::*;
use crate::context_counter::{CallStatus, Usage};
use columns::tests::decode;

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
    example.pass();
    assert_eq!(example.relay.bodies.len(), 1, "{name}");
    example.relay
}

/// Only the release in the envelope varies with the build. Keep every
/// other byte of the shared receiver fixtures, including field order.
fn expected_body(name: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/context_counter/bodies");
    let version = ottto_core::compiled_release_version();
    std::fs::read_to_string(dir.join(format!("{name}.json")))
        .unwrap()
        .replacen(
            r#""collector_version":"context-composition-0.2.0""#,
            &format!(r#""collector_version":"{version}""#),
            1,
        )
        .into_bytes()
}

#[test]
fn session_day_post_bytes_match_shared_bodies() {
    for (name, labels, fill) in [
        ("whole", true, whole as fn(&mut Window)),
        ("split", true, split),
        ("masked", false, masked),
        ("two_units", true, two_units),
    ] {
        let relay = sent(name, labels, fill);
        let expected = expected_body(name);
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

fn send_days(
    session: &str,
    days: impl IntoIterator<Item = DaySums>,
    token_types: bool,
    skills_cache: bool,
) -> Example {
    let mut example = Example::new(|r| {
        r.session = session.into();
        r.generation = 3_703_478_580_823_859_201;
        r.units = days.into_iter().map(|sums| (sums.day, (7, sums))).collect();
    });
    example.now = OffsetDateTime::from_unix_timestamp(TODAY * 86400).unwrap();
    example.relay.live = Some(Hint {
        token_types,
        skills_cache,
        ..hint("a", TODAY)
    });
    example.pass();
    assert_eq!(example.relay.bodies.len(), 1);
    example
}

#[test]
fn saved_types_leave_original_post_bytes_unchanged_without_permission() {
    let mut window = Window::default();
    whole(&mut window);
    window.close();
    let mut sums = window.drain().pop().unwrap();
    let measured = DaySums {
        day: sums.day,
        wake_ups: Some(vec![(
            crate::context_counter::WakeReason::User,
            Some("model-a".into()),
            [1, 1, 2, 3, 4],
        )]),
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
    let expected = expected_body("whole");
    let mut old = json!(sums);
    old.as_object_mut().unwrap().remove("type_rules");
    let mut mixed: DaySums = serde_json::from_value(old).unwrap();
    mixed.merge(&measured);
    assert!(!mixed.counted_by_type());
    sums.merge(&measured);
    assert!(sums.counted_by_type());
    for day in [sums, mixed] {
        let mut example = send_days("whole", [day], false, false);
        assert_eq!(example.relay.last_body.as_slice(), expected);
        example.relay.live.as_mut().unwrap().token_types = true;
        example.pass();
        assert_eq!(example.relay.bodies.len(), 1);
    }
}

#[test]
fn other_rules_keep_only_ordinary_rows_and_always_include_images() {
    let mut window = Window::default();
    whole(&mut window);
    window.close();
    let mut sums = window.drain().pop().unwrap();
    sums.types.push((
        START,
        vec![(Key::part("reply_text"), None, [0, 0, 0, 0, 7])],
    ));
    let mut expected = json!(sums.wire_rows());
    for row in expected.as_array_mut().unwrap() {
        row.as_array_mut().unwrap().resize(17, json!(0));
    }
    for rules in [0, 1, TYPE_RULES + 1] {
        sums.type_rules = rules;
        let example = send_days("whole", [sums.clone()], true, false);
        let body = &example.relay.bodies[0];
        assert!(body["names"].is_array());
        assert_eq!(decode(body)["units"][0]["rows"], expected);
    }
}

#[test]
fn token_types_match_shared_body_including_uncarried_output_and_unplaced_input() {
    let mut window = Window::default();
    measured(&mut window, START - DAY, "model-a", 30);
    window.cache_change(crate::context_counter::CacheChange::Tools, Some(10));
    window.close();
    let mut ordinary = window.drain().pop().unwrap();
    ordinary.type_rules = 0;

    let mut window = Window::default();
    split(&mut window);
    window.close();
    let mut divided = window.drain().pop().unwrap();
    divided.type_rules = 0;

    let mut window = Window::default();
    window.reply_starts(Some(START + DAY), Some("model-a"));
    window.measured_with_charge(
        crate::context_counter::Usage {
            input: Some(100),
            ..Default::default()
        },
        Some(crate::context_counter::Charge {
            types: [10, 20, 30, 40],
            output: 0,
            done: true,
            ..Default::default()
        }),
    );
    // No item explains the ten added tokens. Nothing carries the final reply.
    window.reply_starts(Some(START + DAY + 1000), Some("model-a"));
    window.measured_with_charge(
        crate::context_counter::Usage {
            input: Some(110),
            output: Some(17),
            ..Default::default()
        },
        Some(crate::context_counter::Charge {
            types: [100, 0, 0, 10],
            output: 17,
            done: true,
            ..Default::default()
        }),
    );
    window.tool_result([(read_key("other"), 0)], CallStatus::Ok, None, false, 1);
    window.close();
    let counted = window.drain().pop().unwrap();
    let days = [ordinary, divided, counted];
    let expected_rows: Vec<_> = days
        .iter()
        .map(|sums| json!(sums.column_rows(false, false)))
        .collect();
    let example = send_days("token-types", days, true, true);
    assert_eq!(example.relay.bodies[0]["counting_version"], 2);
    let expected = expected_body("token_types");
    let actual = &example.relay.last_body;
    assert_eq!(actual.len(), expected.len());
    if let Some(index) = actual.iter().zip(&expected).position(|(a, b)| a != b) {
        panic!("column body differs at byte {index}");
    }

    let decoded = decode(&example.relay.bodies[0]);
    let units = decoded["units"].as_array().unwrap();
    assert_eq!(units.len(), 4);
    assert_eq!(units[0]["rows"], expected_rows[0]);
    assert_eq!(
        units[0]["cache_changes"],
        json!([["tools_changed", 1, 10, 0]])
    );
    assert_eq!(units[1]["tools"], json!([["Read", 600, 1]]));
    assert_eq!(units[1]["cache_changes"], json!([]));
    assert_eq!(units[1]["rows"].as_array().unwrap().len(), 5000);
    assert!(units[2].get("tools").is_none() && units[2].get("cache_changes").is_none());
    let split_rows = expected_rows[1].as_array().unwrap();
    assert_eq!(units[1]["rows"].as_array().unwrap(), &split_rows[..5000]);
    assert_eq!(units[2]["rows"].as_array().unwrap(), &split_rows[5000..]);
    assert_eq!(units[3]["rows"], expected_rows[2]);
    // Only the day counted by type says that it looked for starts to divide.
    assert!(units[..3].iter().all(|u| u.get("start_parts").is_none()));
    assert_eq!(units[3]["start_parts"], json!([]));
    assert_eq!(units[3]["rows"][1][20], 10);
    assert_eq!(units[3]["rows"][3][21], 17);
    assert!(example.ack().windows.values().all(|r| r.by_column));
}
