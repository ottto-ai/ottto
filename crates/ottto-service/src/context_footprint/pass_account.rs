//! Whose usage one pass over the recently used folders may send.
//!
//! The folder list and the Codex session starts are kept in memory per Mac,
//! not per account. When another account starts on this Mac without its
//! earlier history, the pass leaves out what was used before that account's
//! first whole day, and it sends nothing once the signed-in account or the
//! device is no longer the one it began with, or the app is paused. Nothing
//! kept on the Mac changes.

use crate::backfill::{PassStart, StartAnswer, StartOwner};
use crate::snapshots::SnapshotSource;
use ottto_core::LocalDeviceBinding;
use std::ops::RangeInclusive;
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
    /// The days this account takes when it started here without its earlier
    /// history: from the first whole UTC day after that start to the day
    /// the pass began on, by this Mac's clock (a use dated later was not
    /// recorded by a clock that agrees with it, and a use made while the
    /// pass runs waits for the next one). `None`: it takes every day. While
    /// the start is not known it takes no day.
    days: Option<RangeInclusive<UtcDay>>,
    /// The last sign-in brought this Mac's whole history.
    full: bool,
    /// Set by the first check that fails: the pass sends nothing after it,
    /// even if the files say the same again later.
    left: AtomicBool,
}

impl PassAccount {
    /// Reads the account file once, for `device`. The pass takes no day until
    /// [`Self::start`] says which ones are this account's.
    pub(crate) fn begin(device: &LocalDeviceBinding) -> Self {
        Self::begin_at(device, OffsetDateTime::now_utc())
    }

    /// [`Self::begin`] for a pass that begins at `now`.
    pub(crate) fn begin_at(device: &LocalDeviceBinding, now: OffsetDateTime) -> Self {
        Self {
            device: device.clone(),
            signed_in: signed_in(),
            days: Some(UtcDay::MAX..=now.date().to_julian_day()),
            full: false,
            left: AtomicBool::new(false),
        }
    }

    /// Takes the account's start from what is saved and the server's `answer`,
    /// once the settings were asked for.
    pub(crate) fn start(
        mut self,
        device_secret: &str,
        support_dir: &Path,
        answer: Option<&StartAnswer>,
    ) -> Self {
        let destination = crate::snapshot_sync::snapshot_upload_destination_namespace(
            &self.device,
            device_secret,
        );
        let owner = StartOwner {
            user: self.signed_in.1.as_deref(),
            device: &self.device,
            destination_namespace: &destination,
        };
        let start = PassStart::save(support_dir, &owner, answer);
        let began = self.days.take().map(|days| *days.end());
        let first = start.first_day();
        self.days = first.zip(began).map(|(first, began)| first..=began);
        self.full = start.state.claim_backfill_policy_full;
        self
    }

    /// Whether a use on `day` is this account's. A use with no known day is
    /// only when the account takes every day.
    pub(crate) fn takes(&self, day: Option<UtcDay>) -> bool {
        match &self.days {
            None => true,
            Some(days) => day.is_some_and(|day| days.contains(&day)),
        }
    }

    /// Whether it is known which days are this account's.
    pub(crate) fn start_known(&self) -> bool {
        self.days
            .as_ref()
            .is_none_or(|days| *days.start() != UtcDay::MAX)
    }

    /// Whether this Mac's whole history is this account's: a known person,
    /// whose sign-in brought it, and no start saved.
    pub(crate) fn takes_whole_history(&self) -> bool {
        self.full && self.days.is_none() && self.signed_in.1.is_some()
    }

    /// What the pass's log line says about the saved start, for the check
    /// after an install: how many went (`sent`), how many the start left out
    /// (`left_no_day`), whether nothing can go because the start is unclear,
    /// and the first day that goes when one is known. An unclear start is a
    /// first day that is no date, as in the daily context upload's line. It
    /// leaves everything out, which its own field says once: the count is
    /// then 0. Counts and that one date only.
    pub(crate) fn log_fields(&self, prefix: &str, sent: usize, left_no_day: usize) -> String {
        let first = self.days.as_ref().map(|days| *days.start());
        let day = first.and_then(|day| time::Date::from_julian_day(day).ok());
        let unclear = first.is_some() && day.is_none();
        let left_no_day = if unclear { 0 } else { left_no_day };
        let mut fields = format!(
            "{prefix}_sent={sent} {prefix}_left_no_day={left_no_day} {prefix}_start_unclear={}",
            u8::from(unclear)
        );
        if let Some(day) = day {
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
