//! A full read larger than the whole day's repair budget waits for a day
//! nothing else took from the budget, then reads the file whole.

use super::*;

/// Rewrite `path` in place with `records` (new bytes under a new inode),
/// modified `ago` before now.
fn replace_with(path: &Path, records: &[Value], ago: Duration) {
    let replacement = path.with_extension("tmp");
    write_records(&replacement, records);
    File::options()
        .write(true)
        .open(&replacement)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - ago)
        .unwrap();
    fs::rename(&replacement, path).unwrap();
}

/// [regress] A rewritten file larger than the day's budget restarted at its
/// end, so its new history was never read. Now the oldest such file is read
/// whole, first, on a day the budget is untouched; it keeps its share while
/// it waits, even past the idle cutoff; smaller files fit around it.
#[test]
fn larger_than_budget_full_reads_wait_then_read_whole() {
    let env = Env::new("composition-v2-oversized-full-reads");
    let now = base_now();
    let cwd = env.cwd();
    let paths =
        ["big_old", "big_new", "small"].map(|name| env.root.join(format!("p/{name}.jsonl")));
    for (n, path) in (1..).zip(&paths) {
        write_records(path, &claude_turn(&cwd, now.date(), n));
    }
    env.run(Source::Claude, now, None);
    let turns = |first: u32, count: u32| -> Vec<Value> {
        (first..first + count)
            .flat_map(|n| claude_turn(&cwd, now.date(), n))
            .collect()
    };
    replace_with(&paths[0], &turns(4, 2), Duration::from_secs(7200));
    replace_with(&paths[1], &turns(6, 2), Duration::from_secs(3600));
    replace_with(&paths[2], &turns(8, 1), Duration::ZERO);
    let sizes = paths.clone().map(|path| fs::metadata(path).unwrap().len());
    // The two rewrites of two turns are larger than the day's budget.
    let total = sizes[2] + 1;
    // Past the idle cutoff for the files' first reads.
    let run = |day: i64, left: u64| {
        env.run_budget(
            Source::Claude,
            now + time::Duration::days(day),
            None,
            (left, total),
            &mut FolderResolver::default(),
        )
    };
    let waiting = |name: &str| read_index(&env.state, Source::Claude).files[name].waiting;
    let read = |stats: &SourceStats| {
        (
            stats.bytes_repair,
            stats.files_read,
            stats.full_read_waiting_files,
        )
    };
    // No budget left: all three wait.
    assert_eq!(read(&run(13, 0)), (0, 0, 3));
    // Untouched budget: the oldest larger file is read whole, alone.
    assert_eq!(read(&run(14, total)), (sizes[0], 1, 2));
    assert!(!waiting("big_old.jsonl") && waiting("big_new.jsonl") && waiting("small.jsonl"));
    // Touched budget: the larger file waits, the small one fits.
    assert_eq!(read(&run(15, total - 1)), (sizes[2], 1, 1));
    assert!(waiting("big_new.jsonl"));
    // The next untouched day reads the other larger file whole.
    let stats = run(16, total);
    assert_eq!(read(&stats), (sizes[1], 1, 0));
    assert_eq!(stats.checkpoint_restarts, 0);
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    assert_eq!(
        v2_rows(&env.scope(Source::Claude).agg),
        whole_rows_of(&refs)
    );
    env.cleanup();
}
