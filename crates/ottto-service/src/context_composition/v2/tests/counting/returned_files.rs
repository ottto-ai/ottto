//! Codex sessions whose plain file is away for a while and then comes back.
use super::*;

/// A session continued after more than 30 days: the daily events and tokens of
/// its older day stay, and only the new lines are read. A file that is gone
/// without a compressed copy is forgotten after 30 days.
#[test]
fn a_codex_session_continued_after_weeks_keeps_its_older_daily_totals() {
    let [other, gone] = <[String; 2]>::try_from(same_shard_names(2)).unwrap();
    // `true`: another session of the same shard is read while the file is away.
    let results = [false, true].map(|other_read| {
        let env = Env::uninstalled("composition-codex-returned-file");
        let start = base_now() - time::Duration::days(40);
        let at = |days| start + time::Duration::days(days);
        let run = |days| env.run(Source::Codex, at(days), None);
        let turn = |n: i64, id: &str| {
            let mut lines = every_family(&env.cwd(), at(n).date()).1;
            lines[0]["payload"]["id"] = json!(id);
            lines
        };
        // Later requests may add to `residency` of an older day.
        let totals = |n: i64| {
            let days = env.scope(Source::Codex).agg.days.into_iter();
            days.filter(|((day, _), _)| *day == day_of(at(n).date()))
                .map(|((_, kind), bucket)| (kind, (bucket.events, bucket.tokens)))
                .collect::<BTreeMap<_, _>>()
        };
        env.install(start);

        let path = env.root.join("a.jsonl");
        let mut lines = turn(1, "c1");
        write_records(&path, &lines);
        write_records(&env.root.join(&gone), &turn(1, "gone")[..1]);
        run(1);
        let before = totals(1);
        assert!(before.values().any(|(_, tokens)| *tokens > 0));

        // The last pass that sees the two plain files is on day 1.
        let compressed = path.with_extension("jsonl.zst");
        fs::rename(&path, &compressed).unwrap();
        fs::remove_file(env.root.join(&gone)).unwrap();
        assert_eq!(run(31).archived, 1);
        assert!(read_index(&env.state, Source::Codex)
            .files
            .contains_key(&gone));
        run(32);
        assert!(!read_index(&env.state, Source::Codex)
            .files
            .contains_key(&gone));
        if other_read {
            write_records(&env.root.join(&other), &turn(35, "other"));
            assert_eq!(run(35).files_read, 1);
        }

        fs::remove_file(&compressed).unwrap();
        let new = turn(40, "c1").split_off(1);
        let new_bytes = body(&new).len() as u64;
        lines.extend(new);
        write_records(&path, &lines);
        let stats = run(40);
        let new_day = totals(40);
        let result = (
            totals(1) == before,
            stats.bytes_new + stats.bytes_repair == new_bytes,
            new_day.values().any(|(_, tokens)| *tokens > 0),
        );
        env.cleanup();
        result
    });
    assert_eq!(results, [(true, true, true); 2]);
}
