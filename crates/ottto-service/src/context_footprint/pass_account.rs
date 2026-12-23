//! Whose usage one pass over the recently used folders may send.
//!
//! The folder list and the Codex session starts are kept in memory per Mac,
//! not per account. When another account starts on this Mac without its
//! earlier history, the pass leaves out what was used before that account's
//! first whole day, and it sends nothing once the signed-in account or the
//! device is no longer the one it began with. Nothing kept on the Mac changes.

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
    /// after the pass began (a use dated later was not recorded by a clock
    /// that agrees with this one). `None`: it takes every day. A start that
    /// was saved but cannot be read, or was saved for another user, takes no
    /// day.
    days: Option<RangeInclusive<UtcDay>>,
    /// Set by the first check that fails: the pass sends nothing after it,
    /// even if the files say the same again later.
    left: AtomicBool,
}

impl PassAccount {
    /// Reads the account file and the saved start once, for `device`.
    pub(crate) fn begin(device: &LocalDeviceBinding, support_dir: &Path) -> Self {
        let signed_in = signed_in();
        let saved = crate::backfill::load_backfill_state(support_dir);
        let now = OffsetDateTime::now_utc();
        // A saved start whose UTC date is out of range cannot be read.
        let no_utc_date = saved
            .backfill_cutoff_at
            .as_deref()
            .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok())
            .is_some_and(|at| at.checked_to_offset(UtcOffset::UTC).is_none());
        let first = if no_utc_date {
            Some(UtcDay::MAX)
        } else {
            crate::context_composition::saved_start(&saved, signed_in.1.as_deref(), now)
                .map(|(_, first)| first)
        };
        Self {
            device: device.clone(),
            signed_in,
            days: first.map(|first| first..=now.date().to_julian_day() + 1),
            left: AtomicBool::new(false),
        }
    }

    /// Whether a use on `day` is this account's. A use with no known day is
    /// only when the account takes every day.
    pub(crate) fn takes(&self, day: Option<UtcDay>) -> bool {
        match &self.days {
            None => true,
            Some(days) => day.is_some_and(|day| days.contains(&day)),
        }
    }

    /// Read right before each send: the device file and the account file
    /// still say what the pass began with, and no identity change (logout,
    /// registration, claim) is in progress. Once false, false for the rest
    /// of the pass.
    pub(crate) fn still_signed_in(&self) -> bool {
        self.still_signed_in_and(|| true)
    }

    /// As [`Self::still_signed_in`], with the caller's own `reads` made before
    /// the identity reservation is read.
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
