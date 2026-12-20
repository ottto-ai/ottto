//! Session-day write accounting for clock and checkpoint failures.
use super::*;

#[test]
fn failed_slot_reservation_reports_only_undrained_clock_activity() {
    use crate::context_composition::v2::harvest::begin_run;
    let dir = clock_state(1);
    // Block the reservation rename after the initial clock rise.
    fs::create_dir(dir.join("run.json")).unwrap();
    let mut lines = Vec::new();
    let result = PassClock::run(
        |clock| {
            begin_run(&dir, instant(2), clock)?;
            Ok(())
        },
        |line| lines.push(line),
    );
    assert!(result.is_err());
    assert_eq!(saved_mark(&dir), 2);
    let bytes = fs::metadata(dir.join(CLOCK_FILE)).unwrap().len();
    assert_eq!(
        lines,
        [format!(
            "session_days source=none clock={bytes} counts={{}}"
        )]
    );

    PassClock::run(
        |clock| {
            clock.sample_clock(&dir, instant(3));
            clock.finish_source(&mut SourceStats::default());
            Ok(())
        },
        |_| panic!("attributed sample logged twice"),
    )
    .unwrap();

    fs::remove_file(dir.join(CLOCK_FILE)).unwrap();
    fs::create_dir(dir.join(CLOCK_FILE)).unwrap();
    PassClock::run(
        |clock| {
            clock.sample_clock(&dir, instant(4));
            Ok(())
        },
        |line| lines.push(line),
    )
    .unwrap();
    assert_eq!(
        lines[1],
        r#"session_days source=none clock=0 counts={"clock_unreadable": 1}"#
    );
}

#[test]
fn successful_saves_count_before_verification_but_failed_saves_do_not() {
    let e = Example::new(|_| {});
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = crate::context_composition::v2::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    let id = shard_id(KEY);
    scope.load_shard(&path, id).unwrap();
    let counts = serde_json::to_vec(&scope.files[KEY].parse.counts)
        .unwrap()
        .len() as u64;
    let file = path.with_extension(format!("s{id:03}.2.zst"));
    let saved = e.dir.join("saved");
    let mut stats = SourceStats::default();
    // Move the committed bytes out of the way before the hash read-back.
    let result = scope.save_shard(&path, id, 2, |packed, bytes| {
        stats.shard_write(false)(packed, bytes);
        fs::rename(&file, &saved).unwrap();
    });
    assert_eq!(result.unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(scope.shards[&id].generation, 1);
    assert_eq!(stats.state_bytes, fs::metadata(saved).unwrap().len());
    assert_eq!(stats.session_writes.counts_shared_uncompressed, counts);
    let line = stats.session_days(SOURCE);
    fs::create_dir(&file).unwrap();
    assert!(scope
        .save_shard(&path, id, 2, stats.shard_write(false))
        .is_err());
    assert_eq!(stats.session_days(SOURCE), line);

    // The totals save succeeds even if the manifest rename fails.
    let blocked = e.dir.join("manifest.json");
    fs::create_dir(&blocked).unwrap();
    let mut bytes = 0;
    assert!(save_scope(&blocked, SOURCE, &scope, &mut bytes).is_err());
    assert_eq!(
        bytes,
        fs::metadata(blocked.with_extension("totals.1.zst"))
            .unwrap()
            .len()
    );
}
