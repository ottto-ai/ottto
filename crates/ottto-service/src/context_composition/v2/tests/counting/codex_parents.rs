//! Progress when new Codex rollouts inherit an active conversation.
use super::*;

/// [behaviour] A due file must make progress across time-limited runs,
/// even if a new subagent names the same growing parent each time.
#[test]
fn new_codex_forks_do_not_starve_an_earlier_shard() {
    const SOURCE: Source = Source::Codex;
    let id = |n: u32| format!("00000000-0000-4000-8000-{n:012x}");
    let key = |n| format!("rollout-{}.jsonl", id(n));
    let mut sessions: Vec<_> = (1..=32).collect();
    sessions.sort_by_key(|&n| scope::shard_id(&key(n)));
    sessions.dedup_by_key(|n| scope::shard_id(&key(*n)));
    let waiting = sessions[0];
    let parent = *sessions.last().unwrap();
    let children = &sessions[1..7];
    let progress = |promote: bool| {
        let env = Env::new("codex-fork-progress");
        let mut uploader = enabled();
        let now = base_now();
        let header = |n| {
            json!({"type":"session_meta","timestamp":ts(now.date(), 0),
            "payload":{"id":id(n),"cwd":env.cwd()}})
        };
        let growing = env.root.join(key(parent));
        write_records(&growing, &[header(parent)]);
        write_records(&env.root.join(key(waiting)), &[header(waiting)]);
        let mut offsets = Vec::new();
        for (i, &child) in children.iter().enumerate() {
            let at = now + time::Duration::hours(8 * i as i64);
            let stamp = |second| {
                (at + time::Duration::seconds(second))
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap()
            };
            let usage = |second| {
                json!({"type":"token_usage_record",
                "timestamp":stamp(second),"payload":{"usage":{"input_tokens":100,"output_tokens":1}}})
            };
            append_records(&growing, &[usage(1), usage(4)]);
            // In the control, the child's parent is absent. Every file
            // is still due, and the waiting file has the first shard.
            let owner = if promote { parent } else { 0 };
            let fork = json!({
                "type":"session_meta","timestamp":stamp(2),
                "payload":{"cwd":env.cwd(),"id":id(child),"thread_source":"subagent",
                    "subagent_history_start_ordinal":1,"forked_from_id":id(owner)}});
            write_records(&env.root.join(key(child)), &[fork, usage(3)]);
            harvest::tests::CUT_AFTER_FILES.set(Some(1));
            let stats = env.run(SOURCE, at, Some(&mut uploader));
            harvest::tests::CUT_AFTER_FILES.set(None);
            assert!(stats.cut);
            assert_eq!(
                (stats.files_read, stats.scopes_committed, stats.scan_errors),
                (1, 1, 0)
            );
            let pins = read_index(&env.state, SOURCE).files;
            offsets.push((pins[&key(waiting)].start, pins[&key(parent)].start));
        }
        env.cleanup();
        offsets
    };
    let control = progress(false);
    assert!(control[0].0 > 0);
    let promoted = progress(true);
    assert!(promoted[0].1 > 0);
    assert!(
        promoted.last().unwrap().0 > 0,
        "waiting and parent offsets by pass: {promoted:?}, control: {control:?}"
    );
}
