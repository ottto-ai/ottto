//! From which moment the usage on this Mac belongs to the connected account.
//!
//! "No start" is an answer of its own: a pass that finds nothing saved asks
//! the server and sends nothing until it knows. The server's settings answer
//! carries the start, so no pass makes a request of its own for it.

use super::{
    backfill_state_path, load_backfill_state, load_backfill_state_for_send, parse_rfc3339,
    update_backfill_state, BackfillState,
};
use ottto_core::LocalDeviceBinding;
use serde_json::Value;
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

/// The server's answer in the settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartAnswer {
    /// Nothing from before this time (RFC 3339) is the account's.
    From(String),
    /// Everything on this Mac is the account's.
    None,
    /// The server's own record of the start cannot be read.
    Unclear,
}

impl StartAnswer {
    /// From both of the server's fields. An answer that is absent, incomplete
    /// or of a later kind is no answer.
    pub(crate) fn decode(state: Option<&Value>, at: Option<&Value>) -> Option<Self> {
        match (state?.as_str()?, at?) {
            ("from", Value::String(at)) if parse_rfc3339(at).is_some() => {
                Some(Self::From(at.clone()))
            }
            ("none", Value::Null) => Some(Self::None),
            ("unclear", _) => Some(Self::Unclear),
            _ => None,
        }
    }
}

/// Why nothing can go yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartWait {
    NoAnswer,
    Unclear,
    /// The answer names a start, and a sign-in kept it from being saved.
    SignIn,
}

impl StartWait {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::NoAnswer => "no_answer",
            Self::Unclear => "unclear",
            Self::SignIn => "sign_in",
        }
    }
}

/// Whose pass it is.
pub(crate) struct StartOwner<'a> {
    /// The signed-in person, noted before the settings are asked for.
    pub(crate) user: Option<&'a str>,
    pub(crate) device: &'a LocalDeviceBinding,
    pub(crate) destination_namespace: &'a str,
}

impl StartOwner<'_> {
    /// The person and the connection that asked are still the ones here.
    fn still_here(&self) -> bool {
        !crate::control::identity_mutation_in_progress()
            && ottto_core::FileDeviceStore::default()
                .load()
                .is_ok_and(|device| device.as_ref() == Some(self.device))
            && signed_in_user().as_deref() == self.user
    }
}

/// The id of the person signed in on this Mac.
pub(crate) fn signed_in_user() -> Option<String> {
    let account = ottto_core::FileAccountStore::default().load().ok()?;
    account.user.map(|user| user.id)
}

impl BackfillState {
    /// Brings the start in line with `answer`, or says why it is not known.
    ///
    /// A start saved for this person stays as it is. A saved "none" counts
    /// for the connection it was given to and gives way to a later start.
    /// While it is not known whose start it is or who is signed in, "none"
    /// removes no start and the later of two starts counts.
    /// `lost`: the Mac no longer has what its last connect saved.
    pub(super) fn settle_start(
        &mut self,
        owner: &StartOwner<'_>,
        answer: Option<&StartAnswer>,
        lost: bool,
    ) -> Option<StartWait> {
        let saved = self.backfill_cutoff_at.as_deref().and_then(parse_rfc3339);
        // A connect that did not learn the person saves an empty one.
        let saved_for = self.backfill_cutoff_user_id.as_deref();
        let saved_for = saved_for.filter(|user| !user.is_empty());
        if saved.is_some() && owner.user.is_some() && saved_for == owner.user {
            return None;
        }
        let whose_is_unknown = owner.user.is_none() || saved_for.is_none();
        let kept = saved.filter(|_| whose_is_unknown);
        match answer {
            Some(StartAnswer::From(at)) if kept > parse_rfc3339(at) => {}
            Some(StartAnswer::None) if kept.is_some() => {}
            Some(StartAnswer::From(at)) => {
                self.backfill_cutoff_at = Some(at.clone());
                self.backfill_cutoff_user_id = owner.user.map(str::to_owned);
                self.backfill_cutoff_destination_namespace =
                    Some(owner.destination_namespace.to_owned());
                self.claim_backfill_policy_full = false;
                self.no_start_device_id = None;
            }
            Some(StartAnswer::None) => {
                self.backfill_cutoff_at = None;
                self.backfill_cutoff_user_id = None;
                self.backfill_cutoff_destination_namespace = None;
                // What a connect that brings the whole history says is lost
                // with the file. A file that is there keeps what it says.
                self.claim_backfill_policy_full |= lost;
                self.no_start_device_id = Some(owner.device.device_id.clone());
            }
            Some(StartAnswer::Unclear) | None => {
                let none_saved = self.no_start_device_id.as_deref()
                    == Some(owner.device.device_id.as_str())
                    && self.backfill_cutoff_at.is_none();
                if !none_saved {
                    return Some(match answer {
                        Some(_) => StartWait::Unclear,
                        None => StartWait::NoAnswer,
                    });
                }
            }
        }
        None
    }

    pub(crate) fn known_start(&self) -> KnownStart {
        KnownStart {
            at: self.backfill_cutoff_at.clone(),
            user_id: self.backfill_cutoff_user_id.clone(),
            destination_namespace: self.backfill_cutoff_destination_namespace.clone(),
            whole_history: self.claim_backfill_policy_full,
            none_for_device: self.no_start_device_id.clone(),
        }
    }

    /// The saved state read again within a pass, with the pass's own start.
    pub(crate) fn load_with_start(support_dir: &Path, start: KnownStart) -> Self {
        Self {
            backfill_cutoff_at: start.at,
            backfill_cutoff_user_id: start.user_id,
            backfill_cutoff_destination_namespace: start.destination_namespace,
            claim_backfill_policy_full: start.whole_history,
            no_start_device_id: start.none_for_device,
            ..load_backfill_state(support_dir)
        }
    }
}

/// The start one pass goes by, whatever the file says later in it.
#[derive(Debug, Clone, Default)]
pub(crate) struct KnownStart {
    at: Option<String>,
    user_id: Option<String>,
    destination_namespace: Option<String>,
    whole_history: bool,
    none_for_device: Option<String>,
}

crate::heap_layout_bound::fields!(KnownStart; at, user_id, destination_namespace, whole_history, none_for_device);

/// What one pass goes by, from its beginning to its end.
pub(crate) struct PassStart {
    /// The saved state, with the start this pass goes by in it.
    pub(crate) state: BackfillState,
    pub(crate) wait: Option<StartWait>,
}

impl PassStart {
    /// For a process that writes nothing here: the daily totals run in one of
    /// their own, and the lock on the file holds within one process only.
    pub(crate) fn read(
        support_dir: &Path,
        owner: &StartOwner<'_>,
        answer: Option<&StartAnswer>,
    ) -> Self {
        let mut state = load_backfill_state_for_send(support_dir);
        // Only a saved "none" says that the whole history is this account's:
        // what that releases is not held again.
        let wait = state.settle_start(owner, answer, false);
        Self { state, wait }
    }

    /// The first day this account takes, when it does not take every one: the
    /// first whole UTC day after its start. The day itself cannot be split.
    /// While the start is not known it is `i32::MAX`, which no day reaches.
    /// This narrows uploads only: what is read and kept here is the same.
    pub(crate) fn first_day(&self) -> Option<i32> {
        if self.wait.is_some() {
            return Some(i32::MAX);
        }
        let at = self.state.backfill_cutoff_at.as_deref()?;
        // A time past the last UTC date is no date.
        let day = parse_rfc3339(at).and_then(|at| at.checked_to_offset(time::UtcOffset::UTC));
        Some(day.map_or(i32::MAX, |at| at.date().to_julian_day() + 1))
    }

    /// For the daemon: saves the answer too, unless the sign-in changed or is
    /// changing: then it does not count, and the pass goes by what is saved
    /// or waits. For a person this Mac does not know, or when the file cannot
    /// be written, it counts for this pass only.
    pub(crate) fn save(
        support_dir: &Path,
        owner: &StartOwner<'_>,
        answer: Option<&StartAnswer>,
    ) -> Self {
        let pass = Self::saved_or_waiting(support_dir, owner, answer);
        note_wait(pass.wait);
        pass
    }

    fn saved_or_waiting(
        support_dir: &Path,
        owner: &StartOwner<'_>,
        answer: Option<&StartAnswer>,
    ) -> Self {
        let pass = Self::read(support_dir, owner, answer);
        // A person this Mac does not know cannot own a saved start.
        if pass.wait.is_some() || owner.user.is_none() {
            return pass;
        }
        let sign_in = crate::control::try_lock_setup_run_binding();
        if sign_in.is_none() || !owner.still_here() {
            let mut pass = Self::read(support_dir, owner, None);
            // A saved "none" is out of date once the server names a start.
            if pass.state.backfill_cutoff_at.is_none()
                && matches!(answer, Some(StartAnswer::From(_)))
            {
                pass.wait = Some(StartWait::SignIn);
            }
            return pass;
        }
        // The pass goes by what is there once the answer is saved: another
        // pass can have saved a start in between.
        let mut settled = None;
        let saved = update_backfill_state(support_dir, |state| {
            let lost = state.prior_history_unverified || file_is_gone(support_dir);
            let wait = state.settle_start(owner, answer, lost);
            settled = Some(Self {
                state: state.clone(),
                wait,
            });
        });
        match (saved, settled) {
            (Ok(()), Some(settled)) => settled,
            (saved, _) => {
                if let Err(error) = saved {
                    let error = crate::snapshot_sync::safe_error(&error);
                    eprintln!("account start not saved: {error}");
                }
                Self::read(support_dir, owner, answer)
            }
        }
    }
}

/// Whether nothing is there at all, not even a link to nothing.
fn file_is_gone(support_dir: &Path) -> bool {
    let found = backfill_state_path(support_dir).symlink_metadata();
    found.is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

static WAITING_SINCE: Mutex<Option<Instant>> = Mutex::new(None);

fn note_wait(wait: Option<StartWait>) {
    let mut since = WAITING_SINCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(wait) = wait else {
        *since = None;
        return;
    };
    let hours = since.get_or_insert_with(Instant::now).elapsed().as_secs() / 3600;
    eprintln!("start_wait={} start_wait_hours={hours}", wait.label());
}

impl crate::heap_layout_bound::HeapLayoutBound for StartAnswer {
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        match self {
            Self::From(at) => at.heap_bound(c),
            Self::None | Self::Unclear => Some(()),
        }
    }
}

/// Neither a start nor a trace of one: the server has to say.
#[cfg(test)]
pub(crate) fn nothing_saved(state: &BackfillState) -> bool {
    let start = state.known_start();
    start.at.is_none()
        && start.user_id.is_none()
        && start.destination_namespace.is_none()
        && !state.prior_history_unverified
}

#[cfg(test)]
mod tests;
