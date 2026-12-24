//! What the gate keeps from the answers it was given.
use super::*;

/// The first day names may go only moves forward, for each account on its
/// own, and a pass without an answer has none. No limit is nothing to keep.
#[test]
fn the_first_day_with_names_only_moves_forward() {
    let mut gate = Gate::default();
    assert_eq!(gate.first_named_day("a", None), (None, false));
    assert_eq!(gate.first_named_day("a", Some(12)), (Some(12), true));
    assert_eq!(gate.first_named_day("a", Some(12)), (Some(12), false));
    assert_eq!(gate.first_named_day("a", Some(11)), (Some(12), false));
    assert_eq!(gate.first_named_day("a", Some(i32::MIN)), (Some(12), false));
    assert_eq!(gate.first_named_day("a", None), (None, false));
    assert_eq!(
        gate.first_named_day("b", Some(i32::MIN)),
        (Some(i32::MIN), false)
    );
    assert!(!gate.names_first.contains_key("b"));
    assert_eq!(gate.first_named_day("a", Some(13)), (Some(13), true));
    // Saved with the gate, and read back.
    let saved: Gate = serde_json::from_value(serde_json::to_value(&gate).unwrap()).unwrap();
    assert_eq!(saved.names_first, gate.names_first);
    let empty = serde_json::to_value(Gate::default()).unwrap();
    assert!(empty.get("names_first").is_none());
}

/// A pass asks for the settings twice. A later first day in the second answer
/// is kept too, so an older answer in the next pass brings no earlier day
/// back.
#[test]
fn every_answer_of_a_pass_is_kept() {
    struct Account(Option<&'static str>);
    impl Uploader for Account {
        fn names_account(&self) -> Option<String> {
            self.0.map(str::to_owned)
        }
        fn upload(&mut self, _: &Value) -> Result<UploadReceipt> {
            Ok(UploadReceipt::default())
        }
    }
    let now = server_nanos("1970-01-11T08:00:00Z").unwrap();
    let dir = clock_state(now - 1);
    let asked = |account: Option<&'static str>, day, pass: Option<&Gate>| {
        let mut uploader = Account(account);
        let target = UploadTarget {
            uploader: &mut uploader,
            machine_id: "test-machine",
            destination: "test-device",
            policy: Default::default(),
            details_enabled: false,
            names_withheld: false,
            names_first: None,
            start: None,
        };
        Gate::refresh(
            (&dir, &PassClock::default()),
            || instant(now),
            SOURCE,
            FetchedHint::default().naming(day),
            Some(&target),
            pass,
            &mut SourceStats::default(),
        )
        .unwrap()
    };
    let saved = || {
        let record = read_json::<InstallRecord>(&install_path(&dir, SOURCE.label()));
        record.unwrap().unwrap().gate.names_first
    };
    let begun = asked(Some("a"), Some(12), None);
    assert_eq!(begun.named, Named::Kept(Some(12)));
    assert_eq!(saved().get("a"), Some(&12));
    // Before the session-day send of the same pass. The account is the one
    // the pass began with, also when it cannot be read just then.
    asked(None, Some(15), Some(&begun));
    assert_eq!(saved().get("a"), Some(&15));
    // The next pass gets an older answer, or one that sets no limit.
    for older in [12, i32::MIN] {
        assert_eq!(
            asked(Some("a"), Some(older), None).named,
            Named::Kept(Some(15))
        );
    }
    // An answer without a day changes nothing, and gives the pass none.
    assert_eq!(asked(Some("a"), None, None).named, Named::Kept(None));
    // Neither does a pass that cannot read its account: nothing is kept, so
    // nothing is used.
    assert_eq!(asked(None, Some(20), None).named, Named::Kept(None));
    // Another account has its own.
    assert_eq!(
        asked(Some("b"), Some(13), None).named,
        Named::Kept(Some(13))
    );
    // An answer that switches counting off still has its day kept.
    let off = FetchedHint {
        settings: Some(Hint::default()),
        server_time: None,
        names_first: Some(16),
        account: Some("a".to_owned()),
    };
    refresh_at(&dir, SOURCE, now, off);
    let kept = BTreeMap::from([("a".to_owned(), 16), ("b".to_owned(), 13)]);
    assert_eq!(saved(), kept);

    // Without a record there is nothing to keep a day in: the pass is told
    // so, and sends its counts without names.
    let bare = ScratchDir::new("window-no-record");
    let mut uploader = Account(Some("a"));
    let target = UploadTarget {
        uploader: &mut uploader,
        machine_id: "test-machine",
        destination: "test-device",
        policy: Default::default(),
        details_enabled: false,
        names_withheld: false,
        names_first: Some(12),
        start: None,
    };
    let gate = Gate::refresh(
        (&bare, &PassClock::default()),
        || instant(now),
        SOURCE,
        FetchedHint::default().naming(Some(12)),
        Some(&target),
        None,
        &mut SourceStats::default(),
    );
    assert_eq!(gate.unwrap().named, Named::Unsaved);
    assert!(!install_path(&bare, SOURCE.label()).exists());
}

/// A build from before the saved first day reads a record that has one,
/// changes nothing else, and leaves the day out when it saves. This build
/// then has no saved day: it goes by the next answer, and names nothing
/// without one.
#[test]
fn a_record_with_a_first_day_reads_in_the_shape_released_before() {
    /// The saved fields of the gate as released before this field.
    #[derive(Default, Serialize, Deserialize)]
    #[serde(default)]
    struct Released {
        era: Option<u64>,
        epoch: u64,
        current: Hint,
        #[serde(skip_serializing_if = "Option::is_none")]
        labels_confirmed_at: Option<i64>,
        confirmed: bool,
        since_nanos: i64,
        latest: BTreeMap<String, i64>,
        erased_through: BTreeMap<String, u64>,
        erased_all_through: u64,
        checked_at: i64,
    }
    #[derive(Default, Serialize, Deserialize)]
    #[serde(default)]
    struct ReleasedRecord {
        gate: Released,
        schema: u32,
        cutoff: i64,
    }
    let mut record = InstallRecord {
        schema: 1,
        cutoff: 7,
        ..Default::default()
    };
    record.gate.era = Some(9);
    record.gate.observe(hint("a", 12), 1);
    assert_eq!(record.gate.first_named_day("a", Some(12)), (Some(12), true));
    let new = serde_json::to_value(&record).unwrap();
    assert_eq!(new["gate"]["names_first"], json!({"a": 12}));

    let old: ReleasedRecord = serde_json::from_value(new.clone()).unwrap();
    let rewritten = serde_json::to_value(&old).unwrap();
    let mut expected = new;
    expected["gate"]
        .as_object_mut()
        .unwrap()
        .remove("names_first");
    assert_eq!(rewritten, expected);

    let mut back: InstallRecord = serde_json::from_value(rewritten).unwrap();
    assert!(back.gate.names_first.is_empty());
    assert_eq!(back.gate.first_named_day("a", None), (None, false));
    assert_eq!(back.gate.first_named_day("a", Some(11)), (Some(11), true));
    // A saved day of another type makes the whole record unreadable here,
    // like any other damaged field: the pass then ends before any upload.
    expected["gate"]["names_first"] = json!({"a": "2026-12-24"});
    assert!(serde_json::from_value::<InstallRecord>(expected).is_err());
}

/// The time of an answer gives the server's day, also when it names no account.
#[test]
fn an_answer_gives_the_servers_day() {
    let nanos = |day: i64| day * DAY * 1_000_000;
    let epoch =
        crate::context_composition::v2::aggregate::day_of(OffsetDateTime::UNIX_EPOCH.date());
    let mut gate = Gate::default();
    gate.observe(hint("a", 12), 1);
    gate.answered(None);
    assert_eq!(gate.names_through, None);
    gate.answered(Some(nanos(12)));
    assert_eq!(gate.names_through, Some(12 + epoch));
    gate.answered(Some(nanos(12) - 1));
    assert_eq!(gate.names_through, Some(11 + epoch));
}

#[test]
fn generation_unique_after_index_loss_and_same_clock() {
    let (mut index, mut s) = counted();
    let first = s.counts[0].generation;
    index
        .begin_counts(&mut s, Mode::Full, 0, 0, None, 2, 100)
        .unwrap();
    assert!(s.counts[1].generation > first);
    assert!(s.counts[1].window.is_none());
    let (_, new) = enabled();
    assert_ne!(first, new.counts[0].generation);
    assert_eq!(first >> 21, 100);
    assert!(generation(&mut 0, 1 << 42).is_none());
}
