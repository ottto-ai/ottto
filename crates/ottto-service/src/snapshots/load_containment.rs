// Record-local load containment preserves unrelated checkpoints.

/// Content-free counts of the records one load or save dropped or normalized.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScanIndexLoadDrops {
    pub(crate) activity: usize,
    pub(crate) accepted: usize,
    pub(crate) quarantine: usize,
}

impl ScanIndexLoadDrops {
    const NONE: Self = Self {
        activity: 0,
        accepted: 0,
        quarantine: 0,
    };

    fn records(&self) -> usize {
        self.activity + self.accepted + self.quarantine
    }
}

static SCAN_INDEX_RECORD_DROPS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
/// Sources already alarmed for an unsupported accepted-ledger version: at
/// most one alarm per source per process. Tests keep the set per thread so
/// parallel tests stay independent.
#[cfg(not(test))]
static SCAN_INDEX_LEDGER_ALARMED: std::sync::Mutex<BTreeSet<&'static str>> =
    std::sync::Mutex::new(BTreeSet::new());

#[cfg(test)]
thread_local! {
    static SCAN_INDEX_LOAD_DROPS_FOR_TEST: std::cell::Cell<ScanIndexLoadDrops> =
        const { std::cell::Cell::new(ScanIndexLoadDrops::NONE) };
    static SCAN_INDEX_LEDGER_ALARMED: std::cell::RefCell<BTreeSet<&'static str>> =
        const { std::cell::RefCell::new(BTreeSet::new()) };
    static SCAN_INDEX_CONTAINMENT_LINES_FOR_TEST: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// This thread's record-drop and ledger-version lines, in emission order.
#[cfg(test)]
pub(crate) fn scan_index_containment_lines_for_test() -> Vec<String> {
    SCAN_INDEX_CONTAINMENT_LINES_FOR_TEST.with(|lines| lines.borrow().clone())
}

fn emit_scan_index_containment_line(line: String) {
    #[cfg(test)]
    SCAN_INDEX_CONTAINMENT_LINES_FOR_TEST.with(|lines| lines.borrow_mut().push(line.clone()));
    eprintln!("{line}");
}

/// The content-free source kind a load names in its lines. Plain `load`
/// (audit, retry driver, tests) and save do not know their source.
fn scan_index_source_label(source: Option<SnapshotSource>) -> &'static str {
    source.map_or("unattributed", SnapshotSource::api_slug)
}

/// Every load refuses an accepted ledger this build does not read, and the
/// source collects nothing meanwhile. Say so once per source per process
/// instead of failing silently each cycle. A newer build's ledger waits for
/// an update; an older build's ledger is never migrated and needs a reset.
fn alarm_unsupported_scan_index_ledger(source: &'static str, version: u8) {
    #[cfg(not(test))]
    let first = SCAN_INDEX_LEDGER_ALARMED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(source);
    #[cfg(test)]
    let first = SCAN_INDEX_LEDGER_ALARMED.with(|alarmed| alarmed.borrow_mut().insert(source));
    if first {
        let cause = if version > SNAPSHOT_ACCEPTED_LEDGER_VERSION {
            "written by a newer build, so this source is paused until a compatible build runs"
        } else {
            "store from an older build; reset needed, so this source is paused until support \
             resets its local data"
        };
        emit_scan_index_containment_line(format!(
            "local snapshot scan index refused: source={source} accepted_ledger_version={version} \
             supported={SNAPSHOT_ACCEPTED_LEDGER_VERSION}; {cause} (alarm once per source per \
             process)"
        ));
    }
}

/// This thread's cumulative record-local load and save drops.
#[cfg(test)]
pub(crate) fn scan_index_load_drops_for_test() -> ScanIndexLoadDrops {
    SCAN_INDEX_LOAD_DROPS_FOR_TEST.with(std::cell::Cell::get)
}

use crate::hex::is_sha256_lower as is_snapshot_fingerprint;

/// Bring an out-of-shape refusal record back to its disposition's shape. The
/// disposition is the explicit state; the count and deadline are its
/// invariants. A RetryPending record keeps its obligation: a deadline beyond
/// the bound (clock rollback or damage) becomes due now, and a count at or
/// above the maximum leaves one more retry before it turns terminal.
fn normalize_snapshot_quarantine_record(record: &mut SnapshotQuarantineRecord, now: u64) {
    match record.disposition {
        SnapshotQuarantineDisposition::RetryPending => {
            record.failed_reconstruction_count = record
                .failed_reconstruction_count
                .min(MAX_SNAPSHOT_RECONSTRUCTION_FAILURES - 1);
            if record.retry_after_unix_seconds
                > now.saturating_add(SNAPSHOT_QUARANTINE_RETRY_SECONDS.saturating_mul(2))
            {
                record.retry_after_unix_seconds = now;
            }
        }
        SnapshotQuarantineDisposition::UnprovenTerminal
        | SnapshotQuarantineDisposition::FolderStopped => {
            record.failed_reconstruction_count = MAX_SNAPSHOT_RECONSTRUCTION_FAILURES;
            record.retry_after_unix_seconds = 0;
        }
        SnapshotQuarantineDisposition::SupersededTerminal => {
            record.failed_reconstruction_count = record
                .failed_reconstruction_count
                .min(MAX_SNAPSHOT_RECONSTRUCTION_FAILURES);
            record.retry_after_unix_seconds = 0;
        }
    }
}

// Existing carried ACKs still use the decoder's original admission bounds.
const CARRIED_ACK_ENTRIES_MAX: usize = 4096;
const CARRIED_ACK_BYTES_MAX: usize = 8 * 1024 * 1024;
const CARRIED_ACK_BUDGET_REFUSAL: &str = "carried ACK debt admission exhausted";

fn unix_seconds_at(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

impl ScanIndex {
    /// Keep the original pending clock when a partial settlement restores debt.
    /// These two scalars are diagnostics, never a reason to retain/drop an ACK.
    fn preserve_carried_ack_clock(&mut self, previous: &Self) {
        self.accepted_rebuild_pending_since_unix_seconds = previous
            .accepted_rebuild_pending_since_unix_seconds
            .or(self.accepted_rebuild_pending_since_unix_seconds);
        self.accepted_rebuild_last_alarm_unix_seconds = previous
            .accepted_rebuild_last_alarm_unix_seconds
            .max(self.accepted_rebuild_last_alarm_unix_seconds);
    }

    fn note_carried_ack_census(
        &mut self,
        source: SnapshotSource,
        census_complete: bool,
        now: SystemTime,
    ) {
        const STALLED_SECONDS: u64 = 7 * 24 * 60 * 60;
        const ALARM_INTERVAL_SECONDS: u64 = 24 * 60 * 60;
        let now = unix_seconds_at(now);
        let age = if self.accepted_rebuild_incidence.is_empty() {
            self.accepted_rebuild_pending_since_unix_seconds = None;
            self.accepted_rebuild_last_alarm_unix_seconds = None;
            0
        } else {
            let first = *self
                .accepted_rebuild_pending_since_unix_seconds
                .get_or_insert(now);
            // Future stamps retain their original value; rollback cannot make
            // age negative, restart the pending clock, or bypass the throttle.
            now.saturating_sub(first)
        };
        if age > STALLED_SECONDS
            && self
                .accepted_rebuild_last_alarm_unix_seconds
                .map_or(true, |last| {
                    now.saturating_sub(last) >= ALARM_INTERVAL_SECONDS
                })
        {
            self.accepted_rebuild_last_alarm_unix_seconds = Some(now);
            emit_scan_index_containment_line(format!(
                "local snapshot carried ACK debt: source={} carried_ack_pending_stalled=1 carried_ack_pending_age_seconds={age} alarm=1 retained=1 visibility_only=1",
                source.api_slug()
            ));
        }
        let retained_carried = self
            .accepted_rebuild_incidence
            .values()
            .map(BTreeSet::len)
            .sum::<usize>();
        let history_held_carried = self
            .accepted_rebuild_incidence
            .iter()
            .filter(|(key, _)| {
                self.files.get(*key).is_some_and(|entry| {
                    self.claude_history_emission_held(&entry.source_file_fingerprint)
                        .is_some()
                })
            })
            .map(|(_, members)| members.len())
            .sum::<usize>()
            .saturating_add(self.claude_history_emission.skipped_carried_entries);
        emit_scan_index_containment_line(format!(
                "local snapshot census: source={} census_complete={} retained_carried_entries={retained_carried} history_held_carried_entries={history_held_carried} carried_ack_pending_age_seconds={age}",
            source.api_slug(), census_complete
        ));
    }

    fn carried_ack_fingerprints(&self) -> BTreeSet<String> {
        self.accepted_rebuild_incidence
            .values()
            .flat_map(BTreeSet::iter)
            .cloned()
            .collect()
    }

    // Charge file slots, identity slots, retained strings, conservative BTree
    // bookkeeping, and the duplicate ACK ledger storage before accepting debt.
    fn carried_ack_debt_size(&self) -> (usize, usize) {
        self.accepted_rebuild_incidence.iter().fold(
            (0usize, 0usize),
            |(entries, bytes), (key, members)| {
                let bytes = bytes.saturating_add(key.len()).saturating_add(256);
                members.iter().fold(
                    (entries.saturating_add(1), bytes),
                    |(entries, bytes), fp| {
                        (
                            entries.saturating_add(1),
                            bytes
                                .saturating_add(fp.len().saturating_mul(2))
                                .saturating_add(256),
                        )
                    },
                )
            },
        )
    }

    fn admit_carried_ack_debt(&self) -> std::result::Result<(), lenient_decode::Error> {
        let (entries, bytes) = self.carried_ack_debt_size();
        if entries > CARRIED_ACK_ENTRIES_MAX || bytes > CARRIED_ACK_BYTES_MAX {
            return Err(lenient_decode::Error::Refused(CARRIED_ACK_BUDGET_REFUSAL));
        }
        Ok(())
    }

    /// Apply the per-record checks one record at a time: drop a non-RFC3339
    /// activity clock (the gate re-reads the file to re-derive it) and a
    /// malformed accepted identity (it can never equal a real body
    /// fingerprint, so it vouched for nothing; the ledger version is kept so
    /// valid acceptance evidence is retained), and normalize every
    /// out-of-shape refusal record in place.
    fn drop_invalid_index_records(&mut self) -> ScanIndexLoadDrops {
        let mut drops = ScanIndexLoadDrops::NONE;
        self.snapshot_activity_at.retain(|_, activity| {
            let keep = valid_snapshot_activity(activity);
            drops.activity += usize::from(!keep);
            keep
        });
        let accepted_before = self.accepted_snapshot_fingerprints.len();
        self.accepted_snapshot_fingerprints
            .retain(|fingerprint| is_snapshot_fingerprint(fingerprint));
        drops.accepted = accepted_before - self.accepted_snapshot_fingerprints.len();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default();
        for record in self.quarantined_snapshot_fingerprints.values_mut() {
            if !snapshot_quarantine_deadline_is_bounded_at(record, now) {
                normalize_snapshot_quarantine_record(record, now);
                drops.quarantine += 1;
            }
        }
        drops
    }
}

/// One content-free line per load or save that repaired anything: the
/// source kind and a separate count per conversion kind; never per entry.
fn note_scan_index_record_drops(stage: &str, source: &str, drops: ScanIndexLoadDrops) {
    note_scan_index_record_drops_and_decode(stage, source, drops, [0; 3]);
}
fn note_scan_index_record_drops_and_decode(
    stage: &str,
    source: &str,
    drops: ScanIndexLoadDrops,
    decode: [usize; 3],
) {
    #[cfg(test)]
    SCAN_INDEX_LOAD_DROPS_FOR_TEST.with(|cell| {
        let total = cell.get();
        cell.set(ScanIndexLoadDrops {
            activity: total.activity + drops.activity,
            accepted: total.accepted + drops.accepted,
            quarantine: total.quarantine + drops.quarantine,
        });
    });
    let records = drops.records() + decode[0];
    if records == 0 {
        return;
    }
    let process_total = SCAN_INDEX_RECORD_DROPS
        .fetch_add(records, std::sync::atomic::Ordering::Relaxed)
        .saturating_add(records);
    emit_scan_index_containment_line(format!(
        "local snapshot scan index {stage} dropped or normalized invalid record(s); index kept: \
         source={source} activity_dropped={} accepted_dropped={} \
         quarantine_normalized={} record_repairs_this_process={process_total} decode_held={} file_records_held={} family_records_held={} authority_normalized=0",
        drops.activity, drops.accepted, drops.quarantine, decode[0], decode[1], decode[2]
    ));
}
