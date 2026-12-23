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
