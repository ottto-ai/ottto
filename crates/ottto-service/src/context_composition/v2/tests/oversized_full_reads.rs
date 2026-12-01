//! A full read larger than the whole day's repair budget waits for a day
//! nothing else took from the budget, then reads the file whole.

use super::*;

/// Rewrite `path` in place with `records`: new bytes under a new inode.
fn replace_with(path: &Path, records: &[Value]) {
    let replacement = path.with_extension("tmp");
    write_records(&replacement, records);
    fs::rename(&replacement, path).unwrap();
}

/// [regress] A rewritten file larger than the day's budget restarted at its
/// end, so its new history was never read. Now the oldest such file is read
/// whole on a day the budget is untouched; the next one waits a day.
#[test]
fn larger_than_budget_full_reads_wait_then_read_whole() {
    let env = Env::new("composition-v2-oversized-full-reads");
    let now = base_now();
    let cwd = env.cwd();
    let older = env.root.join("p/older.jsonl");
    write_records(&older, &claude_turn(&cwd, now.date(), 1));
    let newer = env.root.join("p/newer.jsonl");
    write_records(&newer, &claude_turn(&cwd, now.date(), 2));
    env.run(Source::Claude, now, None);
    let mut records = claude_turn(&cwd, now.date(), 3);
    records.extend(claude_turn(&cwd, now.date(), 4));
    replace_with(&older, &records);
    File::options()
        .write(true)
        .open(&older)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
    let mut records = claude_turn(&cwd, now.date(), 5);
    records.extend(claude_turn(&cwd, now.date(), 6));
    replace_with(&newer, &records);
    let sizes = [&older, &newer].map(|path| fs::metadata(path).unwrap().len());
    // Both files are larger than the budget.
    let budget = 10;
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
    assert_eq!((stats.bytes_repair, stats.full_read_waiting_files), (0, 2));
    // The oldest is read whole; the budget is then used, so the other waits.
    let stats = run(2, budget);
    assert_eq!(
        (
            stats.bytes_repair,
            stats.files_read,
            stats.full_read_waiting_files
        ),
        (sizes[0], 1, 1)
    );
    let index = read_index(&env.state, Source::Claude);
    assert!(!index.files["older.jsonl"].waiting && index.files["newer.jsonl"].waiting);
    // The next day it is read whole too.
    let stats = run(3, budget);
    assert_eq!(
        (
            stats.bytes_repair,
            stats.files_read,
            stats.full_read_waiting_files
        ),
        (sizes[1], 1, 0)
    );
    assert_eq!(stats.checkpoint_restarts, 0);
    let scope = env.scope(Source::Claude);
    assert_eq!(v2_rows(&scope.agg), whole_rows_of(&[&older, &newer]));
    env.cleanup();
}
