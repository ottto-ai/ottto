use super::*;

fn parts(weights: &[u64]) -> Parts {
    let mut parts = Parts::default();
    for (name, weight) in ["first", "second", "third"].into_iter().zip(weights) {
        parts.push(
            Key::Start(Group::YourSetup, Kind::Skill, Some(name.into())),
            *weight,
        );
    }
    parts
}

/// [behaviour] Tied remainders go to the earliest occurrence. Cache cuts
/// split the fitted places and later requests can have a shorter prefix.
#[test]
fn ordered_charges_conserve_each_type() {
    let places = parts(&[10, 10, 10]).fit(31, true).unwrap();
    let tally = [
        Tally {
            length: 31,
            read_end: 7,
            write_1h_end: 15,
            write_5m_end: 25,
            requests: 2,
        },
        Tally {
            length: 13,
            read_end: 13,
            write_1h_end: 13,
            write_5m_end: 13,
            requests: 1,
        },
    ];
    let rows = places.rows(&tally, true).unwrap();
    assert_eq!(rows.len(), 3);
    let mut sums = [0; 5];
    for (row, (name, size, tokens)) in rows.iter().zip([
        ("first", 11, [25, 8, 0, 0, 0]),
        ("second", 10, [2, 8, 12, 0, 0]),
        ("third", 10, [0, 0, 8, 12, 0]),
    ]) {
        assert!(matches!(&row.key, Key::Start(_, _, Some(n)) if n.as_ref() == name));
        assert_eq!(row.size_tokens, Some(size));
        assert_eq!(row.tokens, tokens);
        for (sum, n) in sums.iter_mut().zip(row.tokens) {
            *sum += n;
        }
    }
    assert_eq!(sums, [27, 16, 20, 12, 0]);
}

/// [behaviour] Missing evidence and a gap of at least ten percent stay undivided.
#[test]
fn fit_requires_positive_close_evidence() {
    for (weights, measured, complete, ok) in [
        (&[][..], 100, true, false),
        (&[0], 0, true, false),
        (&[0, 100], 100, true, false),
        (&[100], 100, false, false),
        (&[90], 100, true, false),
        (&[110], 100, true, false),
        (&[109], 100, true, true),
        (&[91], 101, true, true),
    ] {
        assert_eq!(parts(weights).fit(measured, complete).is_some(), ok);
    }
}

/// [format] Every name needs readable labels, and nothing else but the path
/// of an instruction file does: a listed server is named like a loaded one.
#[test]
fn names_need_readable_labels() {
    for (labels, paths) in [(true, true), (true, false), (false, true), (false, false)] {
        for kind in [
            Kind::ToolFull,
            Kind::ToolListed,
            Kind::KeptToolResults,
            Kind::KeptMessages,
            Kind::Skill,
            Kind::ServerListed,
            Kind::ServerInstructions,
            Kind::Instructions,
        ] {
            let mut parts = Parts::default();
            parts.push(Key::Start(Group::YourSetup, kind, Some("name".into())), 1);
            parts.hide_names(NameRules { labels, paths });
            let kept = labels && (paths || kind != Kind::Instructions);
            assert!(matches!(&parts.0[0].0, Key::Start(_, _, name) if name.is_some() == kept));
        }
    }
}

/// The bytes of the shared list of start part names. The receiver's test
/// holds its copy to the same digest, so the list changes on both sides or
/// on neither.
const START_PART_NAMES_SHA256: &str =
    "647bfaabee991fbdd474bcd60842594e32152bf2b89cbff0bf817d81310bb453";

/// [format] Every name a start part can carry follows the shared list. The
/// receiver's own name rule is held to the same list, so a name it would
/// refuse, and the whole unit with it, shows up here first.
#[test]
fn part_names_follow_the_shared_list() {
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/context_counter/start_part_names.json"
    ));
    assert_eq!(
        crate::hex::sha256_lower(text.as_bytes()),
        START_PART_NAMES_SHA256,
        "list edited without the pin the receiver shares"
    );
    let list: serde_json::Value = serde_json::from_str(text).unwrap();
    let cases = list["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let raw = case[1].as_str().unwrap();
        for kind in case[0].as_array().unwrap() {
            let sent: Option<Box<str>> = match kind.as_str().unwrap() {
                "server_listed" | "server_instructions" | "agent" => owner_name(raw, true),
                // A loaded or kept tool without this name goes by a general label.
                "tool_listed" | "tool_full" | "kept_tool_results" | "kept_messages" => {
                    checked_name(raw, true)
                }
                "skill" => names::skill_name(raw, true)
                    .as_deref()
                    .and_then(|name| name.strip_prefix("Skill/"))
                    .map(Into::into),
                "instructions" => crate::context_composition::v2::file::plain_name(raw),
                other => panic!("unknown kind {other}"),
            };
            assert_eq!(sent.as_deref(), case[2].as_str(), "{kind}: {raw}");
        }
        assert_eq!(owner_name(raw, false), None, "{raw}");
        assert_eq!(checked_name(raw, false), None, "{raw}");
    }
}

/// [format] A connector listed with a double underscore keeps one slash, as
/// its rows did before, and a name with more than one goes unsent.
#[test]
fn a_server_name_has_at_most_one_slash() {
    let name = |raw| owner_name(raw, true);
    assert_eq!(
        name("codex_apps__github").as_deref(),
        Some("codex_apps/github")
    );
    assert_eq!(name("github").as_deref(), Some("github"));
    assert_eq!(name("a/b/c"), None);
    assert_eq!(name("a/b__c/d"), None);
}

/// [behaviour] Hiding two names merges their sizes and charges once per start.
#[test]
fn hidden_rows_count_starts_once() {
    let mut places = parts(&[4, 6]).fit(10, true).unwrap();
    places.hide_names(NameRules::default());
    let tally = [Tally {
        length: 10,
        read_end: 5,
        write_1h_end: 5,
        write_5m_end: 5,
        requests: 3,
    }];
    for started in [true, false] {
        let rows = places.rows(&tally, started).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(matches!(rows[0].key, Key::Start(_, _, None)));
        assert_eq!(rows[0].starts, u64::from(started));
        assert_eq!(rows[0].size_tokens, started.then_some(10));
        assert_eq!(rows[0].tokens, [15, 0, 0, 15, 0]);
    }
}

/// [behaviour] Neighbours of one key are saved once; what they are charged stays.
#[test]
fn neighbours_of_one_key_are_one_place() {
    let part = |kind| Key::Start(Group::YourSetup, kind, None);
    let mut parts = Parts::default();
    for (kind, weight) in [
        (Kind::Hooks, 4),
        (Kind::Hooks, 6),
        (Kind::Memory, 5),
        (Kind::Hooks, 5),
    ] {
        parts.push(part(kind), weight);
    }
    let places = parts.fit(20, true).unwrap();
    let ends: Vec<_> = places.0 .0.iter().map(|(_, end)| *end).collect();
    assert_eq!(ends, [10, 15, 20]);
    let tally = [Tally {
        length: 20,
        read_end: 12,
        write_1h_end: 12,
        write_5m_end: 12,
        requests: 1,
    }];
    let rows = places.rows(&tally, true).unwrap();
    let charged: Vec<_> = rows.iter().map(|r| (r.size_tokens, r.tokens)).collect();
    assert_eq!(
        charged,
        [(Some(15), [10, 0, 0, 5, 0]), (Some(5), [2, 0, 0, 3, 0])]
    );
}

/// [privacy] A name with the shape of a key is cleared and its size stays.
#[test]
fn a_name_with_a_key_shape_is_cleared() {
    // Made here, so that the repository holds no such text.
    let front = format!("{}p_{}", "gh", "kV7q".repeat(2));
    let shaped = format!("{front}{}", "kV7q".repeat(3));
    let account = crate::upload_policy::owner_names::account().unwrap();
    // The last one holds it only as the tool was written, `<server>__<tool>`.
    for (name, kept) in [
        ("docs/list".to_string(), true),
        (shaped.clone(), false),
        (format!("docs/{shaped}"), false),
        (format!("{front}/{}", "kV7q".repeat(2)), false),
        // So is a path with a name of the owner.
        (format!("docs/{account}/AGENTS.md"), false),
        (format!("docs/my{account}list/AGENTS.md"), true),
    ] {
        let mut parts = Parts::default();
        let key = Key::Start(Group::YourSetup, Kind::Instructions, Some(name.into()));
        parts.push(key.clone(), 7);
        parts.hide_names(NameRules {
            labels: true,
            paths: true,
        });
        let cleared = Key::Start(Group::YourSetup, Kind::Instructions, None);
        assert!(parts.0 == [(if kept { key } else { cleared }, 7)]);
    }
}
