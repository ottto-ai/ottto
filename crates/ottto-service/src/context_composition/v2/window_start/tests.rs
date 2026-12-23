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

/// [format] A server named on its own needs both settings. Its loaded tools
/// and everything else need readable labels only.
#[test]
fn server_names_need_harvesting_too() {
    for (labels, harvesting, tool, server) in [
        (true, true, true, true),
        (true, false, true, false),
        (false, true, false, false),
        (false, false, false, false),
    ] {
        for (kind, kept) in [
            (Kind::ToolFull, tool),
            (Kind::Skill, tool),
            (Kind::ServerListed, server),
            (Kind::ServerInstructions, server),
            (Kind::Instructions, false),
        ] {
            let mut parts = Parts::default();
            parts.push(Key::Start(Group::YourSetup, kind, Some("name".into())), 1);
            parts.hide_names(NameRules {
                labels,
                servers: harvesting,
                paths: false,
            });
            assert!(matches!(&parts.0[0].0, Key::Start(_, _, name) if name.is_some() == kept));
        }
    }
}

/// [behaviour] Hiding two names merges their sizes and charges once per start.
#[test]
fn hidden_rows_count_starts_once() {
    let mut places = parts(&[4, 6]).fit(10, true).unwrap();
    places.hide_names(NameRules {
        servers: true,
        ..Default::default()
    });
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
