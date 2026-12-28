//! After an update: the state the previous release saved loads, and the
//! first pass reads only what was written after each file's saved place.
//!
//! `fixtures/saved_state/0.1.305` holds states that release 0.1.305 itself
//! wrote, with the transcript it had read and the lines that arrive after the
//! update. The README there says how they were made.
//!
//! Bytes read from a transcript are counted two ways: by the pass's own
//! sums, and by the reader's test counter of every byte taken from a
//! transcript file. Two fixed checks do look before the saved place and are
//! not a read of older data. The check that the file is still the same file
//! reads its first bytes and the bytes that end at a place, `FINGERPRINT_BYTES`
//! each, once for the saved place and once for the place saved after the
//! read. For Claude Code a look at up to `FINGERPRINT_BYTES` before the saved
//! place is counted as `bytes_head`.

use super::super::super::checkpoint::{FINGERPRINT_BYTES, TRANSCRIPT_BYTES};
use super::super::counting::enabled;
use super::*;
use sha2::{Digest, Sha256};

/// Where the saved place of the state lies: inside a turn, with a call whose
/// result has not arrived, or at a window's start before its first reply.
const CASES: [&str; 2] = ["in_turn", "window_start"];

/// The folder name of `source` in the fixture and the place of its
/// transcript under the transcript folder.
fn names(source: Source) -> (&'static str, &'static str) {
    match source {
        Source::Claude => ("claude-code", "p/s1.jsonl"),
        Source::Codex => ("codex", "2026/rollout-2026-11-02T00-00-00-s1.jsonl"),
    }
}

/// The working folder the fixture's transcripts name. The state is keyed by
/// it, so the test needs no folder of its own.
const FOLDER: &str = "/usr/share";

/// The pass after the update runs two days after the state's first lines.
fn pass_time() -> OffsetDateTime {
    Date::from_calendar_date(2026, Month::November, 4)
        .unwrap()
        .midnight()
        .assume_utc()
}

struct Updated {
    env: Env,
    path: PathBuf,
    /// The saved place: the length of the transcript the release had read.
    place: u64,
    /// The lines written after the update.
    later: Vec<u8>,
}

impl Updated {
    /// A Mac right after the update: the transcript as release 0.1.305 last
    /// saw it and the state it saved. `damage` changes the saved state's text
    /// before it is written.
    fn new(case: &str, source: Source, damage: impl Fn(String) -> String) -> Self {
        let (app, name) = names(source);
        let from = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/saved_state/0.1.305")
            .join(case)
            .join(app);
        let env = Env::uninstalled(&format!("composition-after-update-{case}-{app}"));
        let path = env.root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::copy(from.join("read.jsonl"), &path).unwrap();
        lay_down(&from.join("state"), &env.state, &path, &damage);
        Self {
            env,
            place: fs::metadata(&path).unwrap().len(),
            later: fs::read(from.join("later.jsonl")).unwrap(),
            path,
        }
    }

    fn append_later(&self) {
        File::options()
            .append(true)
            .open(&self.path)
            .unwrap()
            .write_all(&self.later)
            .unwrap();
    }

    /// One pass, with every byte it took from a transcript file.
    fn pass(&self, source: Source) -> (SourceStats, u64) {
        TRANSCRIPT_BYTES.set(0);
        let stats = self.env.run(source, pass_time(), Some(&mut enabled()));
        (stats, TRANSCRIPT_BYTES.get())
    }

    /// From the state on disk: the saved place of the transcript, its daily
    /// rows, and whether its counting record holds starts and one that waits.
    fn saved(&self, source: Source) -> (u64, Rows, (bool, bool)) {
        let scope_id = sha256_hex(&[FOLDER]);
        let path = scope_path(&self.env.state, source, &scope_id);
        let mut scope = load_scope(&path, source, &scope_id).unwrap().unwrap();
        scope.load_all_shards(&path).unwrap();
        let scope = Counted::of(scope);
        assert_eq!(scope.files.len(), 1);
        let checkpoint = scope.files.values().next().unwrap();
        assert_eq!(checkpoint.parse.counts.len(), 1);
        let starts = &checkpoint.parse.counts[0].starts;
        (
            checkpoint.offset,
            v2_rows(&scope.agg),
            (!starts.is_empty(), starts.waiting()),
        )
    }
}

/// Writes the fixture's state files under `to` for the transcript at
/// `transcript`. The fixture keeps packed files unpacked, with the three
/// things that belong to the place blanked: the transcript's path, its
/// device and inode, and its modification time. Those are filled in, the
/// files are packed again, and the manifest gets the digests of the two
/// scope files as packed here. Everything else is the release's own text.
fn lay_down(from: &Path, to: &Path, transcript: &Path, damage: &dyn Fn(String) -> String) {
    let meta = fs::metadata(transcript).unwrap();
    let ((dev, ino), mtime) = (file_identity(&meta), stamp(&meta));
    let path = serde_json::to_string(&transcript.to_string_lossy()).unwrap();
    let place = |text: String| {
        text.replace(
            r#""path":"","dev":0,"ino":0"#,
            &format!(r#""path":{path},"dev":{dev},"ino":{ino}"#),
        )
        .replace(
            r#""mtime":[0,0]"#,
            &format!(r#""mtime":[{},{}]"#, mtime.0, mtime.1),
        )
    };
    fs::create_dir_all(to.join("scopes")).unwrap();
    // The manifest and, by kind, the digests of the scope's two packed files.
    let (mut manifest, mut shard, mut totals) = (None, None, None);
    for dir in ["", "scopes"] {
        for entry in fs::read_dir(from.join(dir)).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let text = damage(place(fs::read_to_string(entry.path()).unwrap()));
            let packed = name.strip_suffix(".unpacked").or_else(|| {
                name.strip_suffix(".json")
                    .filter(|name| name.ends_with(".zst"))
            });
            let Some(packed) = packed else {
                if dir == "scopes" && name.ends_with(".json") && !name.ends_with(".upload.json") {
                    manifest = Some((to.join(dir).join(&name), text));
                } else {
                    fs::write(to.join(dir).join(&name), text).unwrap();
                }
                continue;
            };
            let bytes = zstd::encode_all(text.as_bytes(), 1).unwrap();
            fs::write(to.join(dir).join(packed), &bytes).unwrap();
            let digest = Some(format!("{:x}", Sha256::digest(&bytes)));
            if packed.contains(".totals.") {
                totals = digest;
            } else if dir == "scopes" {
                shard = digest;
            }
        }
    }
    let (manifest_path, mut text) = manifest.unwrap();
    let old: Value = serde_json::from_str(&text).unwrap();
    let old_shard = old["shards"].as_object().unwrap().values().next().unwrap();
    for (was, now) in [(&old_shard["sha"], shard), (&old["totals"]["sha"], totals)] {
        text = text.replace(was.as_str().unwrap(), &now.unwrap());
    }
    fs::write(manifest_path, text).unwrap();
}

/// A pass read `new` bytes of one changed file, all of them after its saved
/// place, or no file when nothing was new. `taken` is every byte the pass
/// took from a transcript file.
fn read_only_new(source: Source, stats: &SourceStats, taken: u64, new: u64) -> Result<(), String> {
    let read = (stats.files_read, stats.bytes_new, stats.bytes_repair);
    let again = [
        stats.checkpoint_restarts,
        stats.cold_restarted,
        stats.agent_resets,
        stats.bad_state,
        stats.pins_rebuilt,
        stats.scan_errors,
    ];
    // The two fixed checks of the module's header, for a file that is read.
    let same_file = if new > 0 { 4 * FINGERPRINT_BYTES } else { 0 };
    let before = match source {
        Source::Claude if new > 0 => FINGERPRINT_BYTES,
        _ => 0,
    };
    if read == (u64::from(new > 0), new, 0)
        && again == [0; 6]
        && stats.bytes_head <= before
        && (new..=new + same_file + stats.bytes_head).contains(&taken)
    {
        return Ok(());
    }
    Err(format!(
        "read (files, new, again) = {read:?}, before the place {}, taken from the file {taken}, restarts {again:?}; {new} bytes were new",
        stats.bytes_head
    ))
}

#[test]
fn state_of_the_previous_release_loads_and_the_first_pass_reads_only_what_is_new() {
    for (case, source) in CASES
        .into_iter()
        .flat_map(|case| [Source::Claude, Source::Codex].map(|source| (case, source)))
    {
        // Nothing was written since: no file is read.
        let idle = Updated::new(case, source, |text| text);
        let (place, before, starts) = idle.saved(source);
        assert_eq!(place, idle.place, "{case} {source:?}");
        assert!(place > 2 * FINGERPRINT_BYTES && !before.is_empty());
        // The release divided starts for Codex only. A start that waited
        // for its first reply still waits: one this code could not read
        // would load as none.
        let (kept, waits) = (source == Source::Codex, case == "window_start");
        assert_eq!(starts, (kept, kept && waits), "{case} {source:?}");
        let (stats, taken) = idle.pass(source);
        read_only_new(source, &stats, taken, 0)
            .unwrap_or_else(|e| panic!("{case} {source:?} idle: {e}"));
        assert_eq!(
            idle.saved(source),
            (place, before.clone(), starts),
            "{case} {source:?}"
        );
        idle.env.cleanup();

        // The session went on: only its new lines are read.
        let updated = Updated::new(case, source, |text| text);
        updated.append_later();
        let (stats, taken) = updated.pass(source);
        let new = updated.later.len() as u64;
        read_only_new(source, &stats, taken, new)
            .unwrap_or_else(|e| panic!("{case} {source:?}: {e}"));
        let (now_at, after, _) = updated.saved(source);
        assert_eq!(now_at, place + new, "{case} {source:?}");
        // What the release had counted stays; time in context may grow.
        for (key, was) in &before {
            let now = after[key];
            assert_eq!(
                (now.0, now.1, now.3),
                (was.0, was.1, was.3),
                "{case} {source:?} {key:?}"
            );
            assert!(now.2 >= was.2);
        }
        let last_day = before.keys().map(|(day, _)| *day).max().unwrap();
        assert!(
            after.keys().any(|(day, _)| *day > last_day),
            "{case} {source:?}"
        );
        updated.env.cleanup();
    }
}

/// The check above can fail. With the saved first bytes of the file no longer
/// matching, the file counts as rewritten and is read again from its start:
/// the same check then reports it.
#[test]
fn a_read_from_the_start_after_the_update_is_reported() {
    for source in [Source::Claude, Source::Codex] {
        let seen = std::cell::Cell::new(0);
        let updated = Updated::new("in_turn", source, |text| {
            let mark = r#""head":{"len":4096,"hash":"#;
            seen.set(seen.get() + text.matches(mark).count());
            text.replace(mark, r#""head":{"len":4096,"hash":1"#)
        });
        // The file's record in the index and its record in the scope.
        assert_eq!(seen.get(), 2, "{source:?}");
        updated.append_later();
        let (stats, taken) = updated.pass(source);
        let new = updated.later.len() as u64;
        let report = read_only_new(source, &stats, taken, new).unwrap_err();
        let whole = updated.place + new;
        assert!(
            stats.bytes_repair + stats.bytes_new >= whole && taken >= whole,
            "{source:?}: {report}"
        );
        updated.env.cleanup();
    }
}
