//! Full reads: a file rewritten in place waits for the repair budget, and
//! a full read an earlier build's install left waiting starts at its file's
//! current end instead (none of those bytes is read).

use super::super::checkpoint::{file_identity, stamp, write_packed};
use super::super::harvest::index_path;
use super::*;

struct Fixture {
    grows: PathBuf,
    gone_size: u64,
    index: PathBuf,
}

/// A pin as an earlier build's install wrote it: no scope, from offset zero,
/// waiting for a full read. Written as raw JSON, not through the current
/// pin type.
fn earlier_pin(
    path: &Path,
    size: u64,
    mtime: (i64, u32),
    identity: (u64, u64),
    seen: (Day, i64),
) -> Value {
    json!({
        "path": path.to_string_lossy(),
        "dev": identity.0,
        "ino": identity.1,
        "scope": null,
        "start": 0,
        "size": size,
        "mtime": [mtime.0, mtime.1],
        "waiting": true,
        "done": false,
        "last_seen": seen.0,
        "first_seen": seen.1,
        "unscoped": true,
        "failures": 0,
        "quarantined": false,
        "restart_at_end": false,
        "head": {"len": 0, "hash": 0},
        "tail": {"len": 0, "hash": 0},
    })
}

/// Four transcripts and one deleted file, pinned the way an earlier build's
/// install left them: `kept` and `unscoped` unchanged (the second names a
/// folder that does not exist), `grows` appended to later, `grew` grown
/// before the upgrade, `gone` deleted.
fn earlier_build_state(env: &Env, now: OffsetDateTime) -> Fixture {
    let day = now.date();
    let cwd = env.cwd();
    let installed = now - time::Duration::days(1);
    let seen = (day_of(day) - 1, installed.unix_timestamp());
    let kept = env.root.join("p/kept.jsonl");
    write_records(&kept, &claude_turn(&cwd, day, 1));
    let unscoped = env.root.join("p/unscoped.jsonl");
    let missing = env.root.parent().unwrap().join("no-such-folder");
    write_records(&unscoped, &claude_turn(&missing.to_string_lossy(), day, 2));
    let grows = env.root.join("p/grows.jsonl");
    write_records(&grows, &claude_turn(&cwd, day, 3));
    let grew = env.root.join("p/grew.jsonl");
    write_records(&grew, &claude_turn(&cwd, day, 4));
    let grew_then = fs::metadata(&grew).unwrap();
    append_records(&grew, &claude_turn(&cwd, day, 5));

    let mut files = serde_json::Map::new();
    for path in [&kept, &unscoped, &grows] {
        let metadata = fs::metadata(path).unwrap();
        files.insert(
            path.file_name().unwrap().to_string_lossy().into_owned(),
            earlier_pin(
                path,
                metadata.len(),
                stamp(&metadata),
                file_identity(&metadata),
                seen,
            ),
        );
    }
    files.insert(
        "grew.jsonl".into(),
        earlier_pin(
            &grew,
            grew_then.len(),
            stamp(&grew_then),
            file_identity(&grew_then),
            seen,
        ),
    );
    let gone_size = 5000;
    files.insert(
        "gone.jsonl".into(),
        earlier_pin(
            &env.root.join("p/gone.jsonl"),
            gone_size,
            (installed.unix_timestamp(), 0),
            (1, 1),
            seen,
        ),
    );
    let index = index_path(&env.state, Source::Claude);
    write_packed(
        &index,
        &json!({
            "schema": 1,
            "created": installed.unix_timestamp(),
            "last_scan_started": installed.unix_timestamp(),
            "files": files,
            "cwd_scopes": {},
            "scope_info": {},
            "scope_generations": {},
            "scope_last_pinned": {},
        }),
    )
    .unwrap();
    Fixture {
        grows,
        gone_size,
        index,
    }
}

/// [regress] Full reads an earlier build's install left waiting never
/// drained: they now start at the end and none of their bytes is read.
#[test]
fn earlier_build_install_backlog_starts_at_the_end() {
    let env = Env::new("composition-earlier-install-backlog");
    let now = base_now();
    let fixture = earlier_build_state(&env, now);

    // Every waiting pin starts at its file's end: nothing is read.
    let stats = env.run(Source::Claude, now, None);
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (0, 0)
    );
    assert_eq!(stats.install_forward_only, 5);
    assert_eq!(
        (
            stats.bytes_head,
            stats.bytes_new,
            stats.bytes_repair,
            stats.files_read,
            stats.repair_waiting
        ),
        (0, 0, 0, 0, 0)
    );
    let index = read_index(&env.state, Source::Claude);
    assert_eq!(index.files.len(), 5);
    for (key, pin) in &index.files {
        assert!(!pin.waiting, "{key}");
        if key == "gone.jsonl" {
            assert_eq!(pin.start, fixture.gone_size);
        } else {
            let size = fs::metadata(&pin.path).unwrap().len();
            assert_eq!((pin.start, pin.size), (size, size), "{key}");
        }
    }

    // Bytes appended after the upgrade are read, and only those.
    let appended = claude_turn(&env.cwd(), now.date(), 6);
    append_records(&fixture.grows, &appended);
    let stats = env.run(Source::Claude, now + time::Duration::days(1), None);
    assert_eq!(
        (stats.bytes_new, stats.bytes_repair, stats.files_read),
        (body(&appended).len() as u64, 0, 1)
    );
    assert!(stats.bytes_head > 0);
    assert_eq!(stats.install_forward_only, 0);
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (0, 0)
    );
    let alone = env.root.parent().unwrap().join("appended.jsonl");
    write_records(&alone, &appended);
    assert_eq!(
        v2_rows(&env.scope(Source::Claude).agg),
        whole_rows_of(&[&alone])
    );

    // Nothing changed: no file is opened.
    let stats = env.run(Source::Claude, now + time::Duration::days(2), None);
    assert_eq!(
        (
            stats.bytes_head,
            stats.files_read,
            stats.full_read_waiting_files
        ),
        (0, 0, 0)
    );
    env.cleanup();
}

/// [format] A lost index save only repeats the retirement.
#[test]
fn install_backlog_retirement_repeats_after_a_lost_index_save() {
    let env = Env::new("composition-earlier-install-backlog-lost-save");
    let now = base_now();
    let fixture = earlier_build_state(&env, now);
    let earlier = fs::read(&fixture.index).unwrap();
    let stats = env.run(Source::Claude, now, None);
    assert_eq!(stats.install_forward_only, 5);

    // The index save is lost: the next run retires the same pins again.
    fs::write(fixture.index, earlier).unwrap();
    let stats = env.run(Source::Claude, now + time::Duration::days(1), None);
    assert_eq!(stats.install_forward_only, 5);
    assert_eq!(stats.bytes_new + stats.bytes_repair + stats.bytes_head, 0);
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (0, 0)
    );
    assert!(read_index(&env.state, Source::Claude)
        .files
        .values()
        .all(|pin| !pin.waiting));
    env.cleanup();
}

/// [behaviour] Rewritten files wait for the repair budget, never dropped,
/// and are read whole, newest first.
#[test]
fn waiting_full_reads_drain_newest_first() {
    let env = Env::new("composition-waiting-full-reads");
    let now = base_now();
    let cwd = env.cwd();
    let older = env.root.join("p/older.jsonl");
    write_records(&older, &claude_turn(&cwd, now.date(), 1));
    let newer = env.root.join("p/newer.jsonl");
    write_records(&newer, &claude_turn(&cwd, now.date(), 2));
    env.run(Source::Claude, now, None);
    // Both rewritten in place (new inodes); `older` keeps the older stamp.
    // The newer one is larger: a grant in the wrong order would read the
    // older one and leave no budget for the newer.
    rewrite_by_rename(&older, &claude_turn(&cwd, now.date(), 3));
    File::options()
        .write(true)
        .open(&older)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
    let mut records = claude_turn(&cwd, now.date(), 4);
    records.extend(claude_turn(&cwd, now.date(), 5));
    rewrite_by_rename(&newer, &records);
    let older_size = fs::metadata(&older).unwrap().len();
    let newer_size = fs::metadata(&newer).unwrap().len();
    let run = |day: i64, budget: u64| {
        env.run_with(
            Source::Claude,
            now + time::Duration::days(day),
            None,
            budget,
            &mut FolderResolver::default(),
        )
    };
    // No budget: both wait for their full read.
    let stats = run(1, 0);
    assert_eq!((stats.bytes_repair, stats.files_read), (0, 0));
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (2, older_size + newer_size)
    );

    // Budget for one file: the newest is read whole, the other waits.
    let stats = run(2, newer_size);
    assert_eq!(
        (stats.bytes_repair, stats.bytes_new, stats.files_read),
        (newer_size, 0, 1)
    );
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (1, older_size)
    );
    let index = read_index(&env.state, Source::Claude);
    assert!(!index.files["newer.jsonl"].waiting && index.files["older.jsonl"].waiting);
    // No budget: still waiting, never dropped.
    let stats = run(3, 0);
    assert_eq!((stats.bytes_repair, stats.files_read), (0, 0));
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (1, older_size)
    );
    // Budget again: the rest drains, whole and from its start.
    let stats = run(4, REPAIR_BYTES_PER_DAY);
    assert_eq!((stats.bytes_repair, stats.files_read), (older_size, 1));
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (0, 0)
    );
    let scope = env.scope(Source::Claude);
    for path in [&older, &newer] {
        let checkpoint = scope
            .files
            .values()
            .find(|c| Path::new(&c.path) == path)
            .unwrap();
        assert_eq!(checkpoint.offset, fs::metadata(path).unwrap().len());
    }
    assert_eq!(v2_rows(&scope.agg), whole_rows_of(&[&older, &newer]));
    env.cleanup();
}

/// [behaviour] A full read stops at the size it was granted; bytes appended
/// meanwhile are read forward by the next run.
#[test]
fn full_reads_stop_at_their_granted_end() {
    let env = Env::new("composition-v2-repair-end");
    let now = base_now();
    let day = now.date();
    let cwd = env.cwd();
    let path = env.root.join("p/s.jsonl");
    write_records(&path, &claude_turn(&cwd, day, 1));
    env.run(Source::Claude, now, None);
    // Rewritten in place with no budget: it waits for its full read.
    rewrite_by_rename(&path, &claude_turn(&cwd, day, 3));
    let stats = env.run_with(
        Source::Claude,
        now + time::Duration::days(1),
        None,
        0,
        &mut FolderResolver::default(),
    );
    assert_eq!(stats.full_read_waiting_files, 1);
    let granted = fs::metadata(&path).unwrap().len();
    // The file grows between discovery and its open; the budget holds only
    // its size at discovery.
    let more = claude_turn(&cwd, day, 2);
    harvest::tests::set_grow_before_open(&path, body(&more).into_bytes());
    let stats = env.run_with(
        Source::Claude,
        now + time::Duration::days(2),
        None,
        granted,
        &mut FolderResolver::default(),
    );
    assert_eq!(
        (stats.bytes_repair, stats.bytes_new, stats.repair_waiting),
        (granted, 0, 0)
    );
    // The appended bytes are read forward by the next run.
    let stats = env.run(Source::Claude, now + time::Duration::days(3), None);
    assert_eq!(
        (stats.bytes_repair, stats.bytes_new),
        (0, body(&more).len() as u64)
    );
    assert_eq!(v2_rows(&env.scope(Source::Claude).agg), whole_rows(&path));
    env.cleanup();
}
