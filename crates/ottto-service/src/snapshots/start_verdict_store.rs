//! Content-free bridge from final snapshot uploads to a short-lived reader.
//! The scan index and upload receipts retain hashes, not recoverable start
//! fields. This log therefore records only verdict changes, keyed by a hash
//! of the destination, source and snapshot session id. No transcript is opened here.

use crate::snapshots::{session_start_verdict, SnapshotItem, StartVerdict};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const FILE_NAME: &str = "composition-start-verdicts.jsonl";
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SESSIONS: usize = 50_000;
const KEEP_SECONDS: i64 = 92 * 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    key: String,
    measured: bool,
    at: i64,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Verdicts(BTreeMap<String, Entry>, String, bool);

fn key(destination: &str, source: &str, id: &str) -> String {
    let source = if source == "claude-code" {
        "claude_code"
    } else {
        source
    };
    let mut hash = Sha256::new();
    hash.update(destination.as_bytes());
    hash.update([0]);
    hash.update(source.as_bytes());
    hash.update([0]);
    hash.update(id.as_bytes());
    format!("{:x}", hash.finalize())
}

impl Verdicts {
    pub(crate) fn get(&self, source: &str, id: &str, now: i64) -> StartVerdict {
        self.lookup(source, id, now)
            .unwrap_or(StartVerdict::NotMeasured)
    }

    /// The saved verdicts could not be read, so every lookup misses.
    pub(crate) fn unreadable(&self) -> bool {
        self.2
    }

    /// Distinguish an explicit unmeasured verdict from a verdict still pending.
    pub(crate) fn lookup(&self, source: &str, id: &str, now: i64) -> Option<StartVerdict> {
        self.0
            .get(&key(&self.1, source, id))
            .filter(|entry| entry.at >= now - KEEP_SECONDS && entry.at <= now)
            .map(|entry| {
                if entry.measured {
                    StartVerdict::Measured
                } else {
                    StartVerdict::NotMeasured
                }
            })
    }
}

/// Read once per composition process, independently of the daemon's cache.
/// Missing, corrupt or oversized state supplies no verdict. The reader bounds
/// how long a fresh opening can wait before counting it as unmeasured.
pub(crate) fn load(support: &Path, destination: &str, _now: i64) -> Verdicts {
    let mut verdicts =
        read(support).unwrap_or_else(|_| Verdicts(BTreeMap::new(), String::new(), true));
    verdicts.1 = destination.to_string();
    verdicts
}

/// Same relay authority fence as snapshot delivery, additionally bound to
/// the endpoint and machine. Neither credentials nor raw ids enter the log.
pub(crate) fn destination(namespace: &str, endpoint: &str, machine: &str) -> String {
    let mut hash = Sha256::new();
    for value in [namespace, endpoint, machine] {
        hash.update(value.as_bytes());
        hash.update([0]);
    }
    format!("{:x}", hash.finalize())
}

fn read(support: &Path) -> std::io::Result<Verdicts> {
    let file = match File::open(support.join(FILE_NAME)) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Verdicts::default())
        }
        Err(error) => return Err(error),
    };
    if file.metadata()?.len() > MAX_BYTES {
        return Err(std::io::Error::other("verdict log oversized"));
    }
    let mut out = Verdicts::default();
    for line in BufReader::new(file.take(MAX_BYTES)).lines() {
        let line = line?;
        // A corrupt or torn change might supersede a measured verdict.
        // Treat the whole bridge as unmeasured until the writer repairs it.
        let entry: Entry = serde_json::from_str(&line)?;
        if entry.key.len() != 64 || !entry.key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(std::io::Error::other("invalid verdict key"));
        }
        out.0.insert(entry.key.clone(), entry);
        if out.0.len() > MAX_SESSIONS {
            return Err(std::io::Error::other("verdict session cap exceeded"));
        }
    }
    Ok(out)
}

struct Cached {
    support: PathBuf,
    day: i64,
    verdicts: Verdicts,
    bytes: u64,
}

/// Append only a change in the final wire item's verdict, after a valid ACK.
/// The single daemon writer serializes with itself; readers see complete rows.
/// Daily pruning rewrites only retained latest entries (also enforcing hard
/// byte/session caps). No snapshot format or upload bytes change.
pub(crate) fn record<'a>(
    support: &Path,
    destination: &str,
    source: &str,
    items: impl IntoIterator<Item = &'a SnapshotItem>,
    now: i64,
) -> std::io::Result<u64> {
    static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();
    let mut guard = CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| std::io::Error::other("verdict cache unavailable"))?;
    if guard.as_ref().map_or(true, |c| c.support != support) {
        let (verdicts, bytes) = match read(support) {
            Ok(verdicts) => (
                verdicts,
                fs::metadata(support.join(FILE_NAME)).map_or(0, |m| m.len()),
            ),
            Err(_) => {
                // The rewrite below starts the file empty, before the counter loads it.
                eprintln!("ottto-service: composition_start_verdict unreadable_at_load=1");
                (Verdicts::default(), MAX_BYTES)
            }
        };
        *guard = Some(Cached {
            support: support.to_path_buf(),
            day: -1,
            verdicts,
            bytes,
        });
    }

    let cache = guard.as_mut().expect("initialized");
    let path = support.join(FILE_NAME);
    let full = cache.bytes >= MAX_BYTES - 64 * 1024 || cache.verdicts.0.len() >= MAX_SESSIONS;
    if cache.day != now / 86_400 || full {
        let old_len = cache.verdicts.0.len();
        cache
            .verdicts
            .0
            .retain(|_, e| e.at >= now - KEEP_SECONDS && e.at <= now);
        if cache.verdicts.0.len() >= MAX_SESSIONS {
            evict_oldest(cache);
        }
        if full || cache.verdicts.0.len() != old_len {
            compact(cache, &path, support)?;
        }
        cache.day = now / 86_400;
    }
    let mut written = 0u64;
    let mut file: Option<File> = None;
    for item in items {
        let id = key(destination, source, &item.source_session_id);
        let measured = session_start_verdict(item) == StartVerdict::Measured;
        if cache
            .verdicts
            .0
            .get(&id)
            .is_some_and(|e| e.measured == measured)
        {
            continue;
        }
        let entry = Entry {
            key: id.clone(),
            measured,
            at: now,
        };
        let mut row = serde_json::to_vec(&entry)?;
        row.push(b'\n');
        let new_at_cap =
            !cache.verdicts.0.contains_key(&id) && cache.verdicts.0.len() >= MAX_SESSIONS;
        if cache.bytes + row.len() as u64 > MAX_BYTES || new_at_cap {
            // Compact during the batch too. Existing clears must never be
            // dropped just because a preceding new session reached a cap.
            if let Some(open) = file.take() {
                open.sync_data()?;
            }
            if new_at_cap {
                evict_oldest(cache);
            }
            compact(cache, &path, support)?;
        }
        if file.is_none() {
            file = Some(OpenOptions::new().create(true).append(true).open(&path)?);
        }
        if let Err(error) = file.as_mut().expect("opened").write_all(&row) {
            // A partial append must be compacted before another write.
            cache.bytes = MAX_BYTES;
            return Err(error);
        }
        written += row.len() as u64;
        cache.bytes += row.len() as u64;
        cache.verdicts.0.insert(id, entry);
    }
    if let Some(file) = file {
        file.sync_data()?;
        File::open(support)?.sync_all()?;
    }
    Ok(written)
}

fn evict_oldest(cache: &mut Cached) {
    let mut oldest: Vec<_> = cache
        .verdicts
        .0
        .values()
        .map(|e| (e.at, e.key.clone()))
        .collect();
    oldest.sort();
    let dropped = cache.verdicts.0.len().saturating_sub(MAX_SESSIONS / 2);
    for (_, key) in oldest.into_iter().take(dropped) {
        cache.verdicts.0.remove(&key);
    }
    eprintln!("ottto-service: composition_start_verdict dropped_oldest={dropped}");
}

fn compact(cache: &mut Cached, path: &Path, support: &Path) -> std::io::Result<()> {
    // Until a rewrite lands, the next batch must try it again before it appends.
    cache.bytes = MAX_BYTES;
    let temp = path.with_extension("tmp");
    let mut file = BufWriter::new(File::create(&temp)?);
    for entry in cache.verdicts.0.values() {
        serde_json::to_writer(&mut file, entry)?;
        file.write_all(b"\n")?;
    }
    file.flush()?;
    file.get_ref().sync_all()?;
    fs::rename(temp, path)?;
    File::open(support)?.sync_all()?;
    cache.bytes = fs::metadata(path)?.len();
    eprintln!(
        "ottto-service: composition_start_verdict bytes_compacted={}",
        cache.bytes
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshots::SnapshotSessionStart;

    fn item(id: &str, measured: bool) -> SnapshotItem {
        let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
        item.source_session_id = id.into();
        item.session_start = Some(Box::new(SnapshotSessionStart {
            user_turn_count: measured.then_some(1),
            ..Default::default()
        }));
        item
    }

    #[test]
    fn start_verdict_lookup_distinguishes_missing_and_explicit_unmeasured() {
        let support = crate::test_scratch::private_dir("verdict-lookup");
        let now = 1_790_000_000;
        let current = "synthetic-destination";
        record(&support, current, "codex", [&item("s", false)], now).unwrap();
        let verdicts = load(&support, current, now);
        assert_eq!(
            verdicts.lookup("codex", "s", now),
            Some(StartVerdict::NotMeasured)
        );
        assert_eq!(verdicts.lookup("codex", "missing", now), None);
        assert_eq!(verdicts.lookup("codex", "s", now - 1), None);
        assert_eq!(verdicts.lookup("codex", "s", now + KEEP_SECONDS + 1), None);
        assert_eq!(
            load(&support, "other-destination", now).lookup("codex", "s", now),
            None
        );
        fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn start_verdict_isolated_by_relay_endpoint_and_machine() {
        let support = crate::test_scratch::private_dir("verdict-destination-isolation");
        let now = 1_790_000_000;
        let current = destination("relay-a", "https://one.invalid", "machine-a");
        record(&support, &current, "codex", [&item("s", true)], now).unwrap();
        assert_eq!(
            load(&support, &current, now).get("codex", "s", now),
            StartVerdict::Measured
        );
        for other in [
            destination("relay-b", "https://one.invalid", "machine-a"),
            destination("relay-a", "https://two.invalid", "machine-a"),
            destination("relay-a", "https://one.invalid", "machine-b"),
        ] {
            assert_eq!(
                load(&support, &other, now).get("codex", "s", now),
                StartVerdict::NotMeasured
            );
        }
        fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn start_verdict_clear_survives_reaching_cap_mid_batch() {
        let support = crate::test_scratch::private_dir("verdict-cap-clears");
        let now = 1_790_000_000;
        let current = "synthetic-destination";
        let mut file = BufWriter::new(File::create(support.join(FILE_NAME)).unwrap());
        for i in 0..MAX_SESSIONS - 2 {
            let entry = Entry {
                key: format!("{i:064x}"),
                measured: true,
                at: now,
            };
            serde_json::to_writer(&mut file, &entry).unwrap();
            file.write_all(b"\n").unwrap();
        }
        let entry = Entry {
            key: key(current, "codex", "existing"),
            measured: true,
            at: now,
        };
        serde_json::to_writer(&mut file, &entry).unwrap();
        file.write_all(b"\n").unwrap();
        file.flush().unwrap();
        drop(file);
        let new = item("new", true);
        let clear = item("existing", false);
        // The first row reaches exactly MAX_SESSIONS. The next row must
        // still record its clear, even though the batch is now at the cap.
        record(&support, current, "codex", [&new, &clear], now).unwrap();
        assert_eq!(
            load(&support, current, now).get("codex", "existing", now),
            StartVerdict::NotMeasured
        );
        let saved = load(&support, current, now);
        assert!(!saved.unreadable());
        assert_eq!(saved.0.len(), MAX_SESSIONS);
        assert_eq!(
            saved.lookup("codex", "new", now),
            Some(StartVerdict::Measured)
        );
        assert!(fs::metadata(support.join(FILE_NAME)).unwrap().len() <= MAX_BYTES);
        fs::remove_dir_all(support).unwrap();
    }

    fn full(support: &Path, now: i64) {
        let mut file = BufWriter::new(File::create(support.join(FILE_NAME)).unwrap());
        for i in 0..MAX_SESSIONS {
            let entry = Entry {
                key: format!("{i:064x}"),
                measured: true,
                at: now - (MAX_SESSIONS - i) as i64,
            };
            serde_json::to_writer(&mut file, &entry).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.flush().unwrap();
    }

    #[test]
    fn start_verdicts_past_the_cap_drop_the_oldest_and_stay_readable() {
        let support = crate::test_scratch::private_dir("verdict-cap-drops-oldest");
        let (now, current) = (1_790_000_000, "synthetic-destination");
        full(&support, now);
        record(&support, current, "codex", [&item("new", true)], now).unwrap();
        let saved = load(&support, current, now);
        assert!(!saved.unreadable());
        assert_eq!(saved.0.len(), MAX_SESSIONS / 2 + 1);
        assert!(!saved
            .0
            .contains_key(&format!("{:064x}", MAX_SESSIONS / 2 - 1)));
        assert!(saved.0.contains_key(&format!("{:064x}", MAX_SESSIONS / 2)));
        assert_eq!(
            saved.lookup("codex", "new", now),
            Some(StartVerdict::Measured)
        );
        fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn a_failed_rewrite_is_tried_again_before_the_next_row_is_added() {
        let support = crate::test_scratch::private_dir("verdict-rewrite-fails");
        let (now, current) = (1_790_000_000, "synthetic-destination");
        full(&support, now);
        let blocked = support.join(FILE_NAME).with_extension("tmp");
        fs::create_dir(&blocked).unwrap();
        assert!(record(&support, current, "codex", [&item("lost", true)], now).is_err());
        fs::remove_dir(&blocked).unwrap();
        record(&support, current, "codex", [&item("new", true)], now).unwrap();
        let saved = load(&support, current, now);
        assert!(!saved.unreadable());
        assert_eq!(saved.0.len(), MAX_SESSIONS / 2 + 1);
        assert_eq!(
            saved.lookup("codex", "new", now),
            Some(StartVerdict::Measured)
        );
        fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn a_failed_rewrite_keeps_the_rows_in_memory_over_a_torn_file() {
        let support = crate::test_scratch::private_dir("verdict-rewrite-torn");
        let path = support.join(FILE_NAME);
        let entry = Entry {
            key: "a".repeat(64),
            measured: true,
            at: 1,
        };
        let mut cache = Cached {
            support: support.clone(),
            day: 0,
            verdicts: Verdicts(
                BTreeMap::from([(entry.key.clone(), entry)]),
                String::new(),
                false,
            ),
            bytes: 0,
        };
        fs::write(&path, "torn").unwrap();
        fs::create_dir(path.with_extension("tmp")).unwrap();
        assert!(compact(&mut cache, &path, &support).is_err());
        assert_eq!(cache.bytes, MAX_BYTES);
        assert_eq!(cache.support, support);
        fs::remove_dir(path.with_extension("tmp")).unwrap();
        compact(&mut cache, &path, &support).unwrap();
        assert_eq!(read(&support).unwrap().0.len(), 1);
        fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn a_file_full_by_size_is_rewritten_without_dropping_rows() {
        let support = crate::test_scratch::private_dir("verdict-full-by-size");
        let (now, current) = (1_790_000_000, "synthetic-destination");
        let mut file = BufWriter::new(File::create(support.join(FILE_NAME)).unwrap());
        // Each session many times: over the size mark with 30,000 sessions.
        for i in 0..78_000 {
            let entry = Entry {
                key: format!("{:064x}", i % 30_000),
                measured: true,
                at: now,
            };
            serde_json::to_writer(&mut file, &entry).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.flush().unwrap();
        let size = fs::metadata(support.join(FILE_NAME)).unwrap().len();
        assert!(size > MAX_BYTES - 64 * 1024 && size <= MAX_BYTES);
        record(&support, current, "codex", [&item("new", true)], now).unwrap();
        assert_eq!(load(&support, current, now).0.len(), 30_001);
        fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn a_damaged_row_makes_the_saved_verdicts_unreadable_and_a_missing_file_does_not() {
        let support = crate::test_scratch::private_dir("verdict-unreadable");
        assert!(!load(&support, "synthetic-destination", 0).unreadable());
        fs::write(support.join(FILE_NAME), "torn\n").unwrap();
        assert!(load(&support, "synthetic-destination", 0).unreadable());
        fs::remove_dir_all(support).unwrap();
    }
}
