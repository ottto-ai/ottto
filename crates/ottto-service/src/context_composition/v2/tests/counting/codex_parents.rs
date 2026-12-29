//! Forward progress across cuts when a new child precedes its parent.
use super::*;

const SOURCE: Source = Source::Codex;

fn id(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

fn key(n: u32) -> String {
    format!("rollout-{}.jsonl", id(n))
}

fn sessions() -> Vec<u32> {
    let mut sessions: Vec<_> = (1..=32).collect();
    sessions.sort_by_key(|&n| scope::shard_id(&key(n)));
    sessions.dedup_by_key(|n| scope::shard_id(&key(*n)));
    sessions
}

fn header(env: &Env, n: u32, at: OffsetDateTime, parent: Option<u32>) -> Value {
    let mut meta = json!({"id":id(n),"cwd":env.cwd()});
    if let Some(p) = parent {
        meta["thread_source"] = json!("subagent");
        meta["subagent_history_start_ordinal"] = json!(1);
        meta["forked_from_id"] = json!(id(p));
    }
    let stamp = at
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    json!({"type":"session_meta","timestamp":stamp,"payload":meta})
}

fn usage(n: u64) -> Value {
    json!({"type":"token_usage_record","ordinal":1,
        "payload":{"usage":{"input_tokens":n,"output_tokens":1}}})
}

fn one_file(env: &Env, at: OffsetDateTime, uploader: &mut Flip) -> Index {
    harvest::tests::CUT_AFTER_FILES.set(Some(1));
    let stats = env.run(SOURCE, at, Some(uploader));
    harvest::tests::CUT_AFTER_FILES.set(None);
    assert!(stats.cut);
    assert_eq!(
        (stats.files_read, stats.scopes_committed, stats.scan_errors),
        (1, 1, 0)
    );
    read_index(&env.state, SOURCE)
}

/// [behaviour] A growing parent with a new child each pass cannot displace
/// the first shard. Each child returns to its ordinary position after a cut.
#[test]
fn new_codex_forks_do_not_starve_an_earlier_shard() {
    let sessions = sessions();
    let waiting = sessions[0];
    let parent = *sessions.last().unwrap();
    let children = &sessions[1..7];
    for with_waiting in [true, false] {
        let progress = |matched: bool| {
            let env = Env::new("codex-fork-progress");
            let mut uploader = enabled();
            let now = base_now();
            let growing = env.root.join(key(parent));
            write_records(&growing, &[header(&env, parent, now, None)]);
            if with_waiting {
                write_records(
                    &env.root.join(key(waiting)),
                    &[header(&env, waiting, now, None)],
                );
            }
            let mut read = BTreeMap::new();
            for (i, &child) in children.iter().enumerate() {
                let at = now + time::Duration::hours(8 * i as i64);
                append_records(&growing, &[usage(100 + i as u64)]);
                let fork = header(&env, child, at, matched.then_some(parent));
                write_records(&env.root.join(key(child)), &[fork, usage(100)]);
                let pins = one_file(&env, at, &mut uploader).files;
                for (key, pin) in pins {
                    if pin.start > 0 {
                        read.entry(key).or_insert(i);
                    }
                }
            }
            env.cleanup();
            read
        };
        let control = progress(false);
        let forked = progress(true);
        if with_waiting {
            assert_eq!((control[&key(waiting)], forked[&key(waiting)]), (0, 0));
        } else {
            assert_eq!(forked[&key(parent)], 0);
        }
        for (i, &child) in children[..5].iter().enumerate() {
            assert!(forked[&key(child)] <= i + 1);
            assert!(forked[&key(child)] <= control[&key(child)] + 1);
        }
    }
}

/// [behaviour] A second fork can be discovered after its parent has
/// stopped growing. Its shard then keeps its ordinary position.
#[test]
fn a_child_waits_at_most_one_extra_pass_when_its_parent_goes_idle() {
    let ids = sessions();
    let parent = ids[5];
    let target = ids[3];
    let arrival = |matched: bool| {
        let env = Env::new("codex-idle-parent");
        let mut uploader = enabled();
        let now = base_now();
        write_records(
            &env.root.join(key(parent)),
            &[header(&env, parent, now, None), usage(100)],
        );
        let mut progress = Vec::new();
        for (i, child) in [target, ids[1], ids[4]].into_iter().enumerate() {
            let at = now + time::Duration::hours(i as i64 * 8);
            let fork = header(&env, child, at, matched.then_some(parent));
            write_records(&env.root.join(key(child)), &[fork, usage(100)]);
            let pins = one_file(&env, at, &mut uploader).files;
            progress.push((
                pins[&key(target)].start,
                pins[&key(parent)].start,
                pins[&key(child)].start,
            ));
        }
        env.cleanup();
        progress
    };
    let control = arrival(false);
    let forked = arrival(true);
    assert!(control[0].0 > 0);
    assert!(
        forked[1].0 > 0,
        "target, parent, arrival by pass: {forked:?}, control: {control:?}"
    );
}

/// [behaviour] A plain child still wins over an archive with the same
/// prefix and a different tail, even when the archive is visited first.
/// Two archives keep their original winner.
#[test]
fn the_same_prefix_keeps_the_same_winner() {
    let ids = sessions();
    let (child, copy, parent) = (ids[0], ids[1], ids[2]);
    for compressed in [false, true] {
        for matched in [false, true] {
            let env = Env::new("codex-fork-copies");
            let at = OffsetDateTime::now_utc() + time::Duration::hours(7);
            let mut uploader = enabled();
            let mut fork = header(
                &env,
                child,
                at - time::Duration::days(1),
                matched.then_some(parent),
            );
            fork["padding"] = json!("x".repeat(5000));
            let write = |n, zipped, input| {
                let path = env.root.join(key(n));
                let text = body(&[fork.clone(), usage(input)]);
                if zipped {
                    let path = path.with_extension("jsonl.zst");
                    fs::write(&path, zstd::bulk::compress(text.as_bytes(), 1).unwrap()).unwrap();
                    path
                } else {
                    fs::write(&path, text).unwrap();
                    path
                }
            };
            let path = write(child, compressed, 100);
            write(copy, true, 200);
            record_opening_verdict(&env, SOURCE, &path, at, false);
            write_records(
                &env.root.join(key(parent)),
                &[header(&env, parent, at, None)],
            );
            let first = one_file(&env, at, &mut uploader);
            if compressed || !matched {
                assert!(first.files[&key(child)].start > 0);
            } else {
                assert_eq!(first.files[&key(child)].start, 0);
                assert!(first.files[&key(parent)].start > 0);
            }
            env.run(SOURCE, at, Some(&mut uploader));
            let scope = env.scope(SOURCE);
            assert!(scope.files.contains_key(&key(child)));
            assert!(!scope.files.contains_key(&key(copy)));
            env.cleanup();
        }
    }
}

/// [behaviour] A shard shared with a deferred child keeps both reads,
/// without retaining an intermediate copy during the second visit.
#[test]
fn a_mixed_shard_does_not_raise_the_accounted_peak() {
    let ids = sessions();
    let (child, parent) = (ids[0], ids[3]);
    let peer = (33..10000)
        .find(|&n| scope::shard_id(&key(n)) == scope::shard_id(&key(child)))
        .unwrap();
    let peak = |matched: bool| {
        let env = Env::new("codex-mixed-shard");
        let at = base_now();
        let mut uploader = enabled();
        for n in [peer, parent] {
            write_records(
                &env.root.join(key(n)),
                &[header(&env, n, at, None), usage(100)],
            );
        }
        let warm = env.run(SOURCE, at, Some(&mut uploader));
        assert_eq!(warm.files_read, 2);
        for n in [peer, parent] {
            append_records(&env.root.join(key(n)), &[usage(200)]);
        }
        write_records(
            &env.root.join(key(child)),
            &[
                header(&env, child, at, Some(if matched { parent } else { 0 })),
                usage(200),
            ],
        );
        let stats = env.run(SOURCE, at, Some(&mut uploader));
        assert_eq!(stats.files_read, 3);
        let saved = env.scope(SOURCE);
        for n in [peer, child, parent] {
            assert_eq!(
                saved.files[&key(n)].offset,
                fs::metadata(env.root.join(key(n))).unwrap().len()
            );
        }
        env.cleanup();
        stats.peak_accounted_bytes
    };
    let regular = peak(false);
    let deferred = peak(true);
    assert!(
        deferred <= regular,
        "deferred {deferred}, regular {regular}"
    );
}
