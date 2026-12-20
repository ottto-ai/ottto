//! Retries and generation transitions.
use super::*;

impl From<Hint> for FetchedHint {
    fn from(hint: Hint) -> Self {
        Self {
            roll_ok: false,
            server_time: Some(hint.at),
            settings: Some(hint),
        }
    }
}

fn fetch(changed: &str, labels: Value, flag: Value) -> FetchedHint {
    let decoded = crate::snapshot_client::decode_activity_hint(json!({
        "source":"claude_code", "server_time":"1970-01-13T00:00:00Z",
        "record_count_15m":0, "record_count_24h":0,
        "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
        "recommended_scan_after":"1970-01-13T00:05:00Z",
        "context_footprint_harvest_enabled":true,
        "session_titles_enabled":true, "workspace_labels_enabled":true,
        "context_composition_session_days_contract":"context_composition_session_days:v2",
        "session_days_roll_ok":flag, "window_counts_changed_at":changed, "window_labels_on_since":labels,
    }))
    .unwrap();
    FetchedHint::from_response(decoded, || Ok(Some("a".into()))).unwrap()
}

pub(super) fn response(changed: &str, labels: Value) -> Hint {
    fetch(changed, labels, Value::Null).settings.unwrap()
}

impl FetchedHint {
    pub(in crate::context_composition::v2) fn with_roll_ok(mut self, roll: bool) -> Self {
        self.roll_ok = roll;
        self
    }
}

pub(super) fn assert_retry(first: &Value, retry: &Value) {
    let mut normalized = retry.clone();
    for (i, unit) in normalized["units"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        let old = &first["units"][i]["revision"];
        assert!(unit["revision"].as_u64().unwrap() > old.as_u64().unwrap());
        unit["revision"] = old.clone();
    }
    assert_eq!(first, &normalized);
}

#[test]
fn only_live_boolean_enables_roll_without_advancing_epoch() {
    let mut gate = Gate::default();
    for (flag, enabled) in [
        (Value::Null, false),
        (json!(true), true),
        (json!(false), false),
        (json!("true"), false),
    ] {
        let fresh = fetch("", Value::Null, flag);
        assert_eq!(fresh.roll_ok, enabled);
        gate.update(fresh, ClockSample::Known(1), 1);
        assert_eq!(gate.roll_ok, enabled);
        assert_eq!(gate.epoch, 1);
        let saved = serde_json::to_value(&gate).unwrap();
        assert!(!saved.to_string().contains("roll_ok"));
        assert!(!serde_json::from_value::<Gate>(saved).unwrap().roll_ok);
    }
}

fn saved_record(e: &Example) -> Record {
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    scope.load_shard(&path, shard_id(KEY)).unwrap();
    scope.files.remove(KEY).unwrap().parse.counts.remove(0)
}

#[test]
fn split_retry_uses_one_higher_revision_and_only_piece_zero_names_parent() {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
        r.start = 10;
        r.continues = Some(41);
    });
    e.relay.roll = true;
    e.relay.fail_after = Some(1);
    e.run(false);
    let first = e.relay.bodies.pop().unwrap();
    assert!(saved_record(&e).has_units());
    e.relay.fail_after = None;
    e.run(false);
    assert_retry(&first, &e.relay.bodies[0]);
    let pieces: Vec<_> = e
        .relay
        .bodies
        .iter()
        .flat_map(|body| body["units"].as_array().unwrap())
        .collect();
    assert!(pieces.len() > 1);
    assert_eq!(pieces[0]["pieces"], pieces.len());
    assert_eq!(pieces[0]["continues"], 41);
    for (i, piece) in pieces.iter().enumerate() {
        assert_eq!(piece.get("continues").is_some(), i == 0);
        assert_eq!(piece["piece"], i);
        assert_eq!(piece["revision"], pieces[0]["revision"]);
    }
    assert!(saved_record(&e).has_units());
    assert!(e.ack().windows.values().all(|a| a.answered));
}

#[test]
fn exact_nonempty_day_proofs_are_required_before_roll() {
    let (mut index, mut state) = counted();
    index.gate.roll_ok = true;
    index.gate.checked_at = OffsetDateTime::now_utc().unix_timestamp();
    let r = &mut state.counts[0];
    r.window = None;
    r.units.insert(
        11,
        (
            3,
            DaySums {
                day: 11,
                ..Default::default()
            },
        ),
    );
    let original = r.generation;
    let mut ack = UploadAck::default();
    let first = format!("a/{original}/10");
    let second = format!("a/{original}/11");
    ack.windows.insert(
        first,
        Receipt {
            answered: true,
            revision: 1,
            wire_revision: Some(99),
            ..Default::default()
        },
    );
    assert_eq!(index.roll(r, &ack, 10), None);
    for (answered, rev, invalid) in [
        (true, 2, None),
        (false, 3, Some("build".into())),
        (true, 4, None),
        (true, 3, Some("build".into())),
    ] {
        ack.windows.insert(
            second.clone(),
            Receipt {
                answered,
                revision: rev,
                invalid_build: invalid,
                wire_revision: Some(3),
                ..Default::default()
            },
        );
        assert_eq!(index.roll(r, &ack, 10), None);
        assert_eq!(r.generation, original);
    }
    ack.windows.insert(
        second,
        Receipt {
            answered: true,
            revision: 3,
            ..Default::default()
        },
    );
    index.last_window_ms = 1 << 42;
    assert_eq!(index.roll(r, &ack, 10), None);
    assert_eq!(r.units.len(), 2);
    index.last_window_ms = 1;
    index.gate.fresh_hint = false;
    assert_eq!(index.roll(r, &ack, 10), None);
    index.gate.fresh_hint = true;
    assert_eq!(index.roll(r, &ack, 10), Some(0));
    assert!(r.generation > original);
    assert_eq!(index.roll(r, &ack, 10), None);
    assert_eq!(r.continues, Some(original));
}

#[test]
fn legacy_frozen_retry_rebuilds_above_every_wire_revision_and_strips_arrays() {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
    });
    let key = format!("a/{}/10", saved_record(&e).generation);
    let file = ack_path(&e.dir, SOURCE, SCOPE);
    let mut legacy = json!(UploadAck::default());
    legacy["windows"] = json!({
        (key):{"answered":false,"revision":7,"wire_revision":7,"folder":null,"withheld":false,"invalid_build":null,"frozen":[{"old":true}]},
        "a/other/11":{"answered":false,"revision":5,"wire_revision":99,"folder":null,"withheld":false,"invalid_build":"older"}
    });
    write_json(&file, &legacy).unwrap();
    let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    write_json(&marker, &8u64).unwrap();
    e.relay.fail_after = Some(1);
    e.run(false);
    let first = &e.relay.bodies[0]["units"][0];
    assert!(first["pieces"].as_u64().unwrap() > 1);
    assert_eq!(first["revision"], 100);
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(100));
    assert!(!read_json::<Value>(&file)
        .unwrap()
        .unwrap()
        .to_string()
        .contains("frozen"));
    e.relay.fail_after = None;
    e.run(false);
    assert_eq!(e.relay.bodies[1]["units"][0]["revision"], 101);
    assert!(e.ack().windows.values().all(|a| a.answered));
}

#[test]
fn missing_corrupt_or_exhausted_marker_stops_posts() {
    for bytes in [None, Some("{"), Some("18446744073709551615")] {
        let mut e = Example::new(|_| {});
        let path = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
        if let Some(value) = bytes {
            fs::write(&path, value).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(e.run(false).windows["scope_failed"], 1);
        assert!(e.index.owed_windows.contains(SCOPE));
        assert!(e.relay.bodies.is_empty());
    }
}
#[test]
fn previous_shapes_load_rolled_checkpoint_and_answered_ack() {
    #[derive(Deserialize, Serialize)]
    struct PreviousRecord {
        destination: String,
        #[serde(default)]
        era: Option<u64>,
        #[serde(default)]
        labels_on_since: Option<i128>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        labels_confirmed_at: Option<i64>,
        #[serde(default)]
        from_zero: bool,
        epoch: u64,
        through: u64,
        generation: u64,
        start: u64,
        session: Box<str>,
        agent: bool,
        withheld: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_model: Option<Box<str>>,
        window: Option<Box<Window>>,
        #[serde(default)]
        extra_other_loads: u64,
        units: BTreeMap<i32, (u64, DaySums)>,
        floor: i32,
        #[serde(skip)]
        limit: Option<i32>,
        #[serde(skip)]
        clock_unreadable: bool,
    }
    #[derive(Deserialize, Serialize)]
    struct PreviousAck {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        windows: BTreeMap<String, Receipt>,
        #[serde(default)]
        details_enabled: bool,
        #[serde(default)]
        names_enabled: Option<bool>,
        generation: u64,
        state_sha: String,
        posted_at: i64,
        destination: String,
    }

    let mut e = Example::new(|r| r.window = None);
    let before = saved_record(&e);
    e.run(false);
    let mut saved = before.clone();
    e.index.gate.roll_ok = true;
    e.index.gate.checked_at = OffsetDateTime::now_utc().unix_timestamp();
    assert_eq!(e.index.roll(&mut saved, &e.ack(), 1), Some(0));
    let previous: PreviousRecord =
        serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
    assert_eq!((previous.limit, previous.clock_unreadable), (None, false));
    assert_eq!(previous.start, 30);
    assert_eq!(previous.through, 30);
    assert!(previous.units.is_empty());
    assert_eq!(json!(previous.window), json!(before.window));
    let path = ack_path(&e.dir, SOURCE, SCOPE);
    let old = read_json::<PreviousAck>(&path).unwrap().unwrap();
    assert_eq!(json!(old), json!(e.ack()));
    assert!(path.is_file());
}
