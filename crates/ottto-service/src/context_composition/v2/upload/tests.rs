//! Compare file ranking against the original full sort.

use super::super::{aggregate::FileKey, scope::ScopeInfo};
use super::*;

fn reference_rows(
    scope: &Scope,
    window: Window,
    recent_only: bool,
    dropped: &mut Dropped,
) -> Vec<FileRow> {
    let agg = &scope.agg;
    // Names were resolved when their lines were read; this only keeps the
    // server's rules. A top file is a file read (a `files_read` part).
    let mut unsafe_names = 0u64;
    let mut non_v2 = 0u64;
    let mut keep = |path: &str, kind: Kind, part: Part| -> Option<String> {
        if !part_of(kind, part) || kind != Kind::FilesRead {
            non_v2 += 1;
            return None;
        }
        let name = safe_file_name(path);
        unsafe_names += u64::from(name.is_none());
        name
    };
    // name -> per (kind, part) totals, all kept and 30 days.
    type Totals = BTreeMap<(Kind, Part), (FileTotals, FileTotals)>;
    let mut by_name: BTreeMap<String, Totals> = BTreeMap::new();
    for (key, totals) in agg.all_files.iter().filter(|_| !recent_only) {
        let Some(name) = keep(&key.path, key.kind, key.part) else {
            continue;
        };
        let entry = by_name
            .entry(name)
            .or_default()
            .entry((key.kind, key.part))
            .or_default();
        merge_file_totals(&mut entry.0, totals);
    }
    for ((day, key), totals) in &agg.day_files {
        if *day < window.period_floor || *day > window.today {
            continue;
        }
        let Some(name) = keep(&key.path, key.kind, key.part) else {
            continue;
        };
        let entry = by_name
            .entry(name)
            .or_default()
            .entry((key.kind, key.part))
            .or_default();
        merge_file_totals(&mut entry.1, totals);
    }
    dropped.non_v2 += non_v2;
    dropped.unsafe_text += unsafe_names;
    let mut rows: Vec<FileRow> = by_name
        .into_iter()
        .filter_map(|(name, slots)| {
            // The file's part is the one it entered the most tokens under.
            let (&(kind, part), _) = slots.iter().max_by(|a, b| {
                let a_tokens = if recent_only {
                    (a.1).1.tokens
                } else {
                    (a.1).0.tokens
                };
                let b_tokens = if recent_only {
                    (b.1).1.tokens
                } else {
                    (b.1).0.tokens
                };
                a_tokens.cmp(&b_tokens).then_with(|| b.0.cmp(a.0))
            })?;
            let mut all = FileTotals::default();
            let mut recent = FileTotals::default();
            for (totals, period) in slots.values() {
                merge_file_totals(&mut all, totals);
                merge_file_totals(&mut recent, period);
            }
            if all.events == 0 && recent.events == 0 {
                return None;
            }
            Some(FileRow {
                relative_path_or_name: name,
                category: kind.as_str().to_string(),
                events: all.events.max(recent.events),
                tokens_entered_est: all.tokens.max(recent.tokens),
                last_accessed_at: all.last.or(recent.last).and_then(iso),
                part: Some(part.as_str().to_string()),
                events_30d: recent.events,
                tokens_entered_est_30d: recent.tokens,
                session_count: 0,
                session_count_30d: 0,
            })
        })
        .collect();
    rows.sort_by(|a, b| {
        b.tokens_entered_est
            .cmp(&a.tokens_entered_est)
            .then_with(|| a.relative_path_or_name.cmp(&b.relative_path_or_name))
    });
    rows
}

#[test]
fn bounded_file_ranking_matches_full_sort() {
    assert!(std::mem::size_of::<(String, FileRank)>() <= 144);
    let mut scope = Scope::new(
        "scope",
        ScopeInfo {
            workspace_hash: "f".repeat(64),
            workspace_path: "/synthetic/repository".into(),
            identity: Default::default(),
            common_dir: None,
        },
    );
    let window = Window::ending(100);
    let key = |name: &str, part: Part| FileKey {
        path: name.into(),
        kind: Kind::FilesRead,
        part,
    };
    let totals = |tokens| FileTotals {
        events: 1,
        tokens,
        last: Some(123),
    };
    // Ties across the top-100 boundary in both windows.
    for i in 0..4096 {
        let file = key(&format!("file-{i:04}"), Part::FileTool);
        scope.agg.all_files.insert(file.clone(), totals(i % 13));
        scope
            .agg
            .day_files
            .insert((window.today, file), totals(i % 7));
    }
    // The normalized name combines all five parts. Part ties must be
    // independent of the order in which the spellings were visited.
    for (name, part, all, recent) in [
        (" shared file", Part::MemoryFile, 100, 5),
        ("shared  file", Part::SkillFile, 70, 7),
        ("shared file  ", Part::SkillFile, 30, 3),
        ("shared file", Part::ShellRead, 50, 100),
        ("shared file ", Part::FileTool, 50, 100),
        ("shared   file", Part::InstructionsLater, 0, 5),
    ] {
        let file = key(name, part);
        scope.agg.all_files.insert(file.clone(), totals(all));
        scope
            .agg
            .day_files
            .insert((window.period_floor, file), totals(recent));
    }
    let hash = name_hash("shared file");
    scope.file_sessions = vec![(hash, 1, window.period_floor - 1), (hash, 2, window.today)];
    for day in [window.period_floor - 1, window.today + 1] {
        scope
            .agg
            .day_files
            .insert((day, key("outside", Part::ShellRead)), totals(1000));
    }
    let mut other = key("command", Part::Git);
    other.kind = Kind::CommandOutput;
    for (file, value) in [
        (other, totals(1000)),
        (key("../unsafe", Part::ShellRead), totals(1000)),
        (
            key("empty", Part::ShellRead),
            FileTotals {
                events: 0,
                ..totals(1000)
            },
        ),
    ] {
        scope.agg.all_files.insert(file.clone(), value);
        scope.agg.day_files.insert((window.today, file), value);
    }
    for recent_only in [false, true] {
        let mut expected_drops = Dropped::default();
        let mut expected = reference_rows(&scope, window, recent_only, &mut expected_drops);
        let withheld = TopFilesWithheld {
            files: expected.len() as u64,
            events: expected.iter().map(|row| row.events).sum(),
            tokens: expected.iter().map(|row| row.tokens_entered_est).sum(),
        };
        expected.truncate(UPLOAD_TOP_FILES);
        let mut counted = window;
        if recent_only {
            counted.floor = window.period_floor;
        }
        count_file_sessions(&scope, counted, &mut expected);
        let mut drops = Dropped::default();
        let rows = build_files(&scope, window, recent_only, &mut drops);
        // A session from before the 30 days counts only with the all-time values.
        let shared = rows
            .iter()
            .find(|row| row.relative_path_or_name == "shared file");
        assert_eq!(shared.unwrap().session_count, 2 - u64::from(recent_only));
        assert_eq!(
            serde_json::to_vec(&rows).unwrap(),
            serde_json::to_vec(&expected).unwrap()
        );
        assert_eq!(files_withheld(&scope, window, recent_only), withheld);
        assert_eq!(drops, expected_drops);
    }
}
