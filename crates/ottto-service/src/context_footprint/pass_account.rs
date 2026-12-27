//! Whose usage one pass over the recently used folders may send.
//!
//! The folder list and the Codex session starts are kept in memory per Mac,
//! not per account. When another account starts on this Mac without its
//! earlier history, the pass leaves out what was used before that account's
//! first whole day, and it sends nothing once the signed-in account or the
//! device is no longer the one it began with, or the app is paused. Nothing
//! kept on the Mac changes.

use crate::snapshots::SnapshotSource;
use ottto_core::LocalDeviceBinding;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

/// A UTC day as its Julian day number.
pub(crate) type UtcDay = i32;

/// The UTC day of an RFC 3339 time, as transcript lines carry it.
pub(crate) fn utc_day(stamp: &str) -> Option<UtcDay> {
    let at = OffsetDateTime::parse(stamp, &Rfc3339).ok()?;
    // A time whose UTC date is out of range has no known day.
    Some(at.checked_to_offset(UtcOffset::UTC)?.date().to_julian_day())
}

/// The UTC day of a time in unix seconds.
pub(crate) fn utc_day_of_unix(seconds: i64) -> Option<UtcDay> {
    let at = OffsetDateTime::from_unix_timestamp(seconds).ok()?;
    Some(at.date().to_julian_day())
}

/// The device and the signed-in account one pass began with, and the first
/// day that account takes.
pub(crate) struct PassAccount {
    device: LocalDeviceBinding,
    /// The signed-in organization and user ids.
    signed_in: (Option<String>, Option<String>),
    /// The first whole UTC day after this account's start, when it started
    /// here without its earlier history. `None`: it takes every day.
    first: Option<UtcDay>,
    /// The day the pass began on, by this Mac's clock: the last one a start
    /// lets go. A use dated later was not recorded by a clock that agrees
    /// with it, and a use made while the pass runs waits for the next one.
    today: UtcDay,
    /// The last sign-in brought this Mac's whole history.
    full: bool,
    /// Set by the first check that fails: the pass sends nothing after it,
    /// even if the files say the same again later.
    left: AtomicBool,
}

impl PassAccount {
    /// Reads the account file and the saved start once, for `device`.
    pub(crate) fn begin(device: &LocalDeviceBinding, support_dir: &Path) -> Self {
        Self::begin_at(device, support_dir, OffsetDateTime::now_utc())
    }

    /// [`Self::begin`] for a pass that begins at `now`.
    pub(crate) fn begin_at(
        device: &LocalDeviceBinding,
        support_dir: &Path,
        now: OffsetDateTime,
    ) -> Self {
        let signed_in = signed_in();
        let saved = crate::backfill::load_backfill_state(support_dir);
        Self {
            device: device.clone(),
            signed_in,
            first: saved.start(None).map(crate::backfill::first_whole_day),
            today: now.date().to_julian_day(),
            full: saved.claim_backfill_policy_full,
            left: AtomicBool::new(false),
        }
    }

    /// Goes by the start the server names too: the later of the two counts.
    pub(crate) fn not_before(mut self, named: Option<OffsetDateTime>) -> Self {
        self.first = self.first.max(named.map(crate::backfill::first_whole_day));
        self
    }

    /// Whether a use on `day` is this account's. A use with no known day is
    /// only when the account takes every day.
    pub(crate) fn takes(&self, day: Option<UtcDay>) -> bool {
        self.first
            .is_none_or(|first| day.is_some_and(|day| (first..=self.today).contains(&day)))
    }

    /// Whether this Mac's whole history is this account's: a known person,
    /// whose sign-in brought it, and no start.
    pub(crate) fn takes_whole_history(&self) -> bool {
        self.full && self.first.is_none() && self.signed_in.1.is_some()
    }

    /// What the pass's log line says about the account's start, for the check
    /// after an install: how many went (`sent`), how many the start left out
    /// (`left_no_day`), and the first day that goes when there is a start.
    /// Counts and that one date only.
    pub(crate) fn log_fields(&self, prefix: &str, sent: usize, left_no_day: usize) -> String {
        let mut fields = format!("{prefix}_sent={sent} {prefix}_left_no_day={left_no_day}");
        let day = self.first.map(time::Date::from_julian_day);
        if let Some(Ok(day)) = day {
            fields.push_str(&format!(" {prefix}_start_day={day}"));
        }
        fields
    }

    /// Read right before each send: the device file and the account file
    /// still say what the pass began with, `source` is not paused, and no
    /// identity change (logout, registration, claim) is in progress. Once
    /// false, false for the rest of the pass; what it did not send waits for
    /// the next one.
    pub(crate) fn may_send(&self, support_dir: &Path, source: SnapshotSource) -> bool {
        self.still_signed_in_and(|| {
            crate::snapshot_sync::snapshot_source_on(&self.device, support_dir, source)
        })
    }

    /// `items` one by one, until `deadline` or until a check of this pass has
    /// failed: from then on the pass has nothing more to send, so it takes no
    /// further item.
    pub(crate) fn until_stopped<'a, I>(
        &'a self,
        deadline: std::time::Instant,
        items: I,
    ) -> impl Iterator<Item = I::Item> + 'a
    where
        I: IntoIterator,
        I::IntoIter: 'a,
    {
        let goes_on =
            move || std::time::Instant::now() < deadline && !self.left.load(Ordering::Acquire);
        items.into_iter().take_while(move |_| goes_on())
    }

    /// The account and device part of [`Self::may_send`], with the caller's
    /// own `reads` made before the identity reservation is read.
    pub(crate) fn still_signed_in_and(&self, reads: impl FnOnce() -> bool) -> bool {
        let still = !self.left.load(Ordering::Acquire)
            && super::memory_inventory_admitted_after(|| {
                ottto_core::FileDeviceStore::default()
                    .load()
                    .ok()
                    .flatten()
                    .as_ref()
                    == Some(&self.device)
                    && signed_in() == self.signed_in
                    && reads()
            });
        if !still {
            self.left.store(true, Ordering::Release);
        }
        still
    }
}

fn signed_in() -> (Option<String>, Option<String>) {
    let Ok(account) = ottto_core::FileAccountStore::default().load() else {
        return (None, None);
    };
    (
        account.organization.map(|organization| organization.id),
        account.user.map(|user| user.id),
    )
}
