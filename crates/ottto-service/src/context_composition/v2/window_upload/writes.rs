//! Bytes and time one pass spends on session-day state, and its log line.
use super::{Source, SourceStats};

#[derive(Debug, Default, Clone)]
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
pub(in crate::context_composition::v2) struct SessionWrites {
    pub(super) counts_shared_uncompressed: u64,
    pub(super) counts_all_uncompressed: u64,
    pub(super) session_shards: u64,
    pub(super) frozen_uncompressed: u64,
    pub(super) receipts_uncompressed: u64,
    pub(super) install: u64,
    pub(super) clock: u64,
    pub(super) ack_packed: u64,
    pub(in crate::context_composition::v2) upload_us: u64,
    pub(in crate::context_composition::v2) counted_bytes: u64,
}

impl SourceStats {
    pub(in crate::context_composition::v2) fn shard_write(
        &mut self,
        session_only: bool,
    ) -> impl FnOnce(u64, u64) + '_ {
        move |packed, counts| {
            self.state_bytes += packed;
            self.session_writes.counts_all_uncompressed += counts;
            if session_only {
                self.session_writes.session_shards += packed;
            } else {
                self.session_writes.counts_shared_uncompressed += counts;
            }
        }
    }

    pub(in crate::context_composition::v2) fn record_ack(
        &mut self,
        write: crate::context_composition::v2::upload::AckWrite,
    ) {
        self.state_bytes += write.bytes;
        self.session_writes.frozen_uncompressed += write.frozen_uncompressed;
        self.session_writes.receipts_uncompressed += write.receipts_uncompressed;
        if write.receipts_uncompressed != 0 {
            self.session_writes.ack_packed += write.bytes;
        }
    }

    pub(in crate::context_composition::v2) fn record_install(&mut self, bytes: u64) {
        self.state_bytes += bytes;
        self.session_writes.install += bytes;
    }

    pub(super) fn record_clock(&mut self, bytes: u64) {
        self.state_bytes += bytes;
        self.session_writes.clock += bytes;
    }

    pub(in crate::context_composition::v2) fn session_days(&self, source: Source) -> String {
        let SessionWrites {
            counts_shared_uncompressed,
            counts_all_uncompressed,
            session_shards,
            frozen_uncompressed,
            receipts_uncompressed,
            install,
            clock,
            ack_packed,
            upload_us,
            counted_bytes,
        } = self.session_writes;
        let upload_cpu_ms = upload_us / 1000;
        // Estimate at 0.5 ms per MB of forward range, including any prefix
        // before a window opened mid-read.
        let read_cpu_ms_est = counted_bytes as f64 / 2_000_000.0;
        let feature_bytes = counts_shared_uncompressed
            + session_shards
            + frozen_uncompressed
            + receipts_uncompressed
            + install
            + clock;
        let mut counts = self.windows.clone();
        if self.lines.replies_before_birth > 0 {
            counts.insert(
                "replies_before_birth".into(),
                self.lines.replies_before_birth,
            );
        }
        if self.lines.reply_lines_older_than_file > 0 {
            counts.insert(
                "reply_lines_older_than_file".into(),
                self.lines.reply_lines_older_than_file,
            );
        }
        if self.lines.history_lines_skipped > 0 {
            counts.insert(
                "history_lines_skipped".into(),
                self.lines.history_lines_skipped,
            );
        }
        if self.lines.cache_ignored_late_numbers > 0 {
            counts.insert(
                "cache_ignored_late_numbers".into(),
                self.lines.cache_ignored_late_numbers,
            );
        }
        format!(
            "session_days source={source:?} feature_bytes={feature_bytes} counts_shared_uncompressed={counts_shared_uncompressed} session_shards={session_shards} frozen_uncompressed={frozen_uncompressed} receipts_uncompressed={receipts_uncompressed} install={install} clock={clock} state_bytes={} counts_all_uncompressed={counts_all_uncompressed} ack_packed={ack_packed} upload_cpu_ms={upload_cpu_ms} counted_bytes={counted_bytes} read_cpu_ms_est={read_cpu_ms_est:.3} counts={:?}",
            self.state_bytes, counts
        )
    }

    pub(in crate::context_composition::v2) fn count(&mut self, key: &str, n: usize) {
        *self.windows.entry(key.to_owned()).or_default() += n;
    }
}
