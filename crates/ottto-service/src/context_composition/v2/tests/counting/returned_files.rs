//! Codex sessions whose plain file is away for a while and then comes back.
use super::*;

/// The daily totals of a day must not change when a session that was already
/// counted continues on a later day.
#[test]
fn a_codex_session_continued_after_weeks_keeps_its_older_daily_totals() {
    // The session's saved place is in a shard with others. `true`: another
    // session of that shard is read while the file is away.
    let changed = [false, true].map(|other_read| {
        let env = Env::uninstalled("composition-codex-returned-file");
        let start = base_now() - time::Duration::days(40);
        let at = |days| start + time::Duration::days(days);
        let run = |days| env.run(Source::Codex, at(days), None);
        let turn = |n: i64| every_family(&env.cwd(), at(n).date()).1;
        env.install(start);

        let path = env.root.join("a.jsonl");
        let mut lines = turn(1);
        write_records(&path, &lines);
        run(1);
        let old_day = || {
            // Later requests may add to `residency` of an older day.
            let days = env.scope(Source::Codex).agg.days.into_iter();
            days.filter(|((day, _), _)| *day == day_of(at(1).date()))
                .map(|((_, kind), bucket)| (kind, (bucket.events, bucket.tokens)))
                .collect::<BTreeMap<_, _>>()
        };
        let before = old_day();
        assert!(before.values().any(|(_, tokens)| *tokens > 0));

        let compressed = path.with_extension("jsonl.zst");
        fs::rename(&path, &compressed).unwrap();
        assert_eq!(run(2).archived, 1);
        // The last pass that saw the plain file was on day 1.
        assert_eq!(run(33).archived_unpinned, 0);
        assert_eq!(run(34).archived_unpinned, 1);
        if other_read {
            let shard = scope::shard_id("a.jsonl");
            let other = (0..10_000)
                .map(|n| format!("other{n}.jsonl"))
                .find(|key| scope::shard_id(key) == shard)
                .unwrap();
            write_records(&env.root.join(other), &turn(35));
            assert_eq!(run(35).files_read, 1);
        }

        fs::remove_file(&compressed).unwrap();
        lines.extend(turn(40).into_iter().skip(1));
        write_records(&path, &lines);
        assert_eq!(run(40).files_read, 1);
        let after = old_day();
        env.cleanup();
        after != before
    });
    assert_eq!(changed, [false, false]);
}
