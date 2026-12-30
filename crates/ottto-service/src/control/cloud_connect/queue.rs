//! The in-memory sign queue between the service and the Mac app: signatures the app is asked for
//! and the request to have a person confirm this Mac. Each request is taken by one verified signer
//! connection, bounded by its own expiry, and the app's answer is handed back to
//! the caller that queued it. Nothing here is persisted; a restart drops every request.

use serde::Serialize;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

/// A queued request wakes the app unless a hello arrived this recently.
const HELLO_FRESH_FOR: Duration = Duration::from_secs(3);
/// How long an approval or a confirm request waits for the app to take it.
const TAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_WAKE_INTERVAL: Duration = Duration::from_secs(3);

/// An answered or expired request stays this long past its expiry for its caller to collect.
const KEEP_AFTER_EXPIRY_SECONDS: i64 = 60;
/// How long the app may offer to confirm this Mac before nobody answered.
pub(super) const CONFIRM_OFFER_SECONDS: i64 = 5 * 60;
/// The longest a started check runs: the server's browser sign-in and code windows together.
const CONFIRM_CHECK_SECONDS: i64 = 40 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignKind {
    /// A silent device-key signature over a server challenge.
    DeviceProof,
    /// The user's Touch ID approval of `approval_id` for `attempt_id`.
    Approval {
        attempt_id: String,
        approval_id: String,
    },
    /// A person confirms this Mac for cloud connect in the app. It carries no payload, and the
    /// answer opens nothing by itself: the server says whether this Mac has a key.
    ConfirmMac,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignOutcome {
    /// A DER P-256 signature over the request's payload bytes.
    Signed(Vec<u8>),
    Declined,
    BiometricUnavailable,
    AppUnavailable,
    /// The app holds no device key, whatever the server has on file for this Mac.
    NoKey,
    /// The person finished the check of this Mac.
    Confirmed,
    /// The check of this Mac started and ended unfinished.
    Stopped,
    /// Expired before the app answered, or no longer known.
    Expired,
    /// A newer approval for the same attempt replaced it.
    Superseded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignQueueError {
    /// No signer channel on this Mac.
    SignerUnavailable,
    /// The expiry is not in the future.
    AlreadyExpired,
}

/// A request handed to a signer connection by `cloud_sign_poll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct PolledSignRequest {
    pub(super) request_id: String,
    pub(super) kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) attempt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) approval_id: Option<String>,
    pub(super) payload_b64: String,
    pub(super) expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AnswerRefused {
    /// Unknown, answered, expired, superseded, or taken by another connection.
    NotLive,
    /// An answer this kind of request does not have.
    WrongKind,
}

/// Where a request to confirm this Mac stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ConfirmState {
    /// The app has it, or may still take it.
    Waiting,
    /// The person started the check.
    Checking,
    Confirmed,
    Declined,
    Stopped,
    NoAnswer,
    /// The app did not take it in time, or could not offer it.
    AppUnavailable,
}

/// What `enqueue` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Queued {
    pub(super) request_id: String,
    /// No recent hello or wake attempt and this request reserved a wake.
    pub(super) wake_app: bool,
}

#[derive(Default)]
pub struct SignQueue {
    state: Mutex<QueueState>,
    answered: Condvar,
}

#[derive(Default)]
struct QueueState {
    next_id: u64,
    requests: Vec<QueuedRequest>,
    last_hello: Option<Instant>,
    last_wake: Option<Instant>,
}

struct QueuedRequest {
    id: String,
    kind: SignKind,
    payload: Vec<u8>,
    expires_at: i64,
    queued_at: Instant,
    taken_by: Option<u64>,
    /// The person started the check a confirm request asks for.
    started: bool,
    outcome: Option<SignOutcome>,
}

impl SignQueue {
    fn lock(&self) -> MutexGuard<'_, QueueState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queues `payload` for the app to sign until `expires_at` (Unix seconds). One request per
    /// approval id: queuing the same approval again returns the retained request, and a new approval
    /// for the same attempt supersedes the old one. One confirm request at a time: another joins it.
    pub(super) fn enqueue(
        &self,
        kind: SignKind,
        payload: Vec<u8>,
        expires_at: i64,
    ) -> Result<Queued, SignQueueError> {
        let mut state = self.lock();
        let now = unix_now();
        state.settle(now);
        if kind == SignKind::ConfirmMac {
            if let Some(index) = state.requests.iter().position(|request| {
                request.kind == SignKind::ConfirmMac && request.outcome.is_none()
            }) {
                let request_id = state.requests[index].id.clone();
                let wake_app =
                    state.requests[index].taken_by.is_none() && state.reserve_wake(Instant::now());
                return Ok(Queued {
                    request_id,
                    wake_app,
                });
            }
        }
        let mut superseded = None;
        if let SignKind::Approval {
            attempt_id,
            approval_id,
        } = &kind
        {
            if let Some(live) = state.requests.iter().find(|request| {
                matches!(&request.kind, SignKind::Approval { approval_id: live, .. } if live == approval_id)
            }) {
                return Ok(Queued {
                    request_id: live.id.clone(),
                    wake_app: false,
                });
            }
            superseded = state.requests.iter().position(|request| {
                request.outcome.is_none()
                    && matches!(&request.kind, SignKind::Approval { attempt_id: live, .. } if live == attempt_id)
            });
        }
        if expires_at <= now {
            return Err(SignQueueError::AlreadyExpired);
        }
        if let Some(index) = superseded {
            state.requests[index].outcome = Some(SignOutcome::Superseded);
            self.answered.notify_all();
        }
        state.next_id += 1;
        let request_id = format!("sign_{}", state.next_id);
        state.requests.push(QueuedRequest {
            id: request_id.clone(),
            kind,
            payload,
            expires_at,
            queued_at: Instant::now(),
            taken_by: None,
            started: false,
            outcome: None,
        });
        let wake_app = state.reserve_wake(Instant::now());
        Ok(Queued {
            request_id,
            wake_app,
        })
    }

    /// Waits up to `timeout` for the app's answer and takes it. `None` when the request is still
    /// live at the timeout; it stays queued until the caller cancels it or it expires.
    pub fn wait(&self, request_id: &str, timeout: Duration) -> Option<SignOutcome> {
        let deadline = Instant::now() + timeout;
        let mut state = self.lock();
        loop {
            let now = unix_now();
            state.settle(now);
            let Some(index) = state
                .requests
                .iter()
                .position(|request| request.id == request_id)
            else {
                return Some(SignOutcome::Expired);
            };
            if state.requests[index].outcome.is_some() {
                return state.requests.remove(index).outcome;
            }
            let until_expiry = Duration::from_secs(
                u64::try_from(state.requests[index].expires_at - now).unwrap_or(0),
            );
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            state = self
                .answered
                .wait_timeout(
                    state,
                    left.min(until_expiry.max(Duration::from_millis(100))),
                )
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    /// Retains a native answer for readback and identical R5 retries.
    pub(super) fn approval_outcome(&self, request_id: &str) -> Option<SignOutcome> {
        let mut state = self.lock();
        let request = state.requests.iter_mut().find(|request| {
            request.id == request_id && matches!(request.kind, SignKind::Approval { .. })
        })?;
        if request.taken_by.is_none() && request.queued_at.elapsed() >= TAKE_TIMEOUT {
            request.outcome.get_or_insert(SignOutcome::AppUnavailable);
        }
        request.outcome.clone()
    }

    /// Reads a confirm request without taking its answer: every command that joined it reads the
    /// same one. A request no longer known (long past its end, or a restarted service) reads as
    /// unanswered.
    pub(super) fn confirm_state(&self, request_id: &str) -> ConfirmState {
        let mut state = self.lock();
        state.settle(unix_now());
        let Some(request) = state
            .requests
            .iter()
            .find(|request| request.id == request_id && request.kind == SignKind::ConfirmMac)
        else {
            return ConfirmState::NoAnswer;
        };
        match &request.outcome {
            None if request.started => ConfirmState::Checking,
            None => ConfirmState::Waiting,
            Some(SignOutcome::Confirmed) => ConfirmState::Confirmed,
            Some(SignOutcome::Declined) => ConfirmState::Declined,
            Some(SignOutcome::Stopped) => ConfirmState::Stopped,
            Some(SignOutcome::Expired) if request.started => ConfirmState::Stopped,
            Some(SignOutcome::Expired) => ConfirmState::NoAnswer,
            Some(_) => ConfirmState::AppUnavailable,
        }
    }

    /// The person started the check: the request now lives as long as the check may.
    pub(super) fn start_check(
        &self,
        connection: u64,
        request_id: &str,
    ) -> Result<(), AnswerRefused> {
        let mut state = self.lock();
        let now = unix_now();
        state.settle(now);
        let request = state.live(connection, request_id)?;
        if request.kind != SignKind::ConfirmMac {
            return Err(AnswerRefused::WrongKind);
        }
        if !request.started {
            request.started = true;
            request.expires_at = now + CONFIRM_CHECK_SECONDS;
        }
        Ok(())
    }

    /// Retires the attempt's native approvals once the server no longer offers one.
    pub(super) fn cancel_attempt(&self, attempt_id: &str) {
        for request in &mut self.lock().requests {
            if matches!(&request.kind, SignKind::Approval { attempt_id: id, .. } if id == attempt_id)
            {
                request.outcome = Some(SignOutcome::Superseded);
            }
        }
    }

    /// Drops a request its caller no longer waits for.
    pub fn cancel(&self, request_id: &str) {
        self.lock()
            .requests
            .retain(|request| request.id != request_id);
    }

    /// A verified hello on a signer connection: the app's loop is running.
    pub(super) fn record_hello(&self) {
        self.lock().last_hello = Some(Instant::now());
    }

    #[cfg(test)]
    pub(in crate::control) fn assert_idle_after_hello(&self) {
        let state = self.lock();
        assert!(state.last_hello.is_some());
        assert!(state.last_wake.is_none());
        assert!(state.requests.is_empty());
        assert_eq!(state.next_id, 0);
    }

    /// Hands every live request no other connection holds to `connection`.
    pub(super) fn poll(&self, connection: u64, vertex: bool) -> Vec<PolledSignRequest> {
        let mut state = self.lock();
        state.settle(unix_now());
        state
            .requests
            .iter_mut()
            .filter(|request| {
                request.outcome.is_none()
                    && (vertex
                        || !matches!(request.kind, SignKind::Approval { .. })
                        || !serde_json::from_slice::<serde_json::Value>(&request.payload)
                            .is_ok_and(|facts| facts["source"] == "vertex"))
                    && request.taken_by.is_none_or(|taken| taken == connection)
            })
            .map(|request| {
                request.taken_by = Some(connection);
                let (kind, attempt_id, approval_id) = match &request.kind {
                    SignKind::DeviceProof => ("device_proof", None, None),
                    SignKind::Approval {
                        attempt_id,
                        approval_id,
                    } => (
                        "approval",
                        Some(attempt_id.clone()),
                        Some(approval_id.clone()),
                    ),
                    SignKind::ConfirmMac => ("confirm_mac", None, None),
                };
                PolledSignRequest {
                    request_id: request.id.clone(),
                    kind,
                    attempt_id,
                    approval_id,
                    payload_b64: super::wire::encode_base64url(&request.payload),
                    expires_at: request.expires_at,
                }
            })
            .collect()
    }

    /// Records the app's answer: only for a live request the same connection polled.
    pub(super) fn answer(
        &self,
        connection: u64,
        request_id: &str,
        outcome: SignOutcome,
    ) -> Result<(), AnswerRefused> {
        let mut state = self.lock();
        let now = unix_now();
        state.settle(now);
        let request = state.live(connection, request_id)?;
        if !request.kind.answers_with(&outcome) {
            return Err(AnswerRefused::WrongKind);
        }
        request.end(outcome, now);
        self.answered.notify_all();
        Ok(())
    }

    /// A signer connection ended: its unanswered requests go back to the queue for the app's next
    /// verified connection. A check that had started ends: the app that ran it is gone.
    pub(super) fn release(&self, connection: u64) {
        let now = unix_now();
        for request in self
            .lock()
            .requests
            .iter_mut()
            .filter(|request| request.taken_by == Some(connection) && request.outcome.is_none())
        {
            if request.started {
                request.end(SignOutcome::Stopped, now);
                continue;
            }
            request.taken_by = None;
            request.queued_at = Instant::now();
        }
    }
}

impl SignKind {
    fn answers_with(&self, outcome: &SignOutcome) -> bool {
        match self {
            Self::DeviceProof => !matches!(outcome, SignOutcome::Confirmed | SignOutcome::Stopped),
            Self::Approval { .. } => !matches!(
                outcome,
                SignOutcome::NoKey | SignOutcome::Confirmed | SignOutcome::Stopped
            ),
            Self::ConfirmMac => matches!(
                outcome,
                SignOutcome::Confirmed
                    | SignOutcome::Declined
                    | SignOutcome::Stopped
                    | SignOutcome::AppUnavailable
            ),
        }
    }
}

impl QueuedRequest {
    fn end_untaken_confirm(&mut self, now: i64) {
        if self.kind == SignKind::ConfirmMac
            && self.outcome.is_none()
            && self.taken_by.is_none()
            && self.queued_at.elapsed() >= TAKE_TIMEOUT
        {
            self.end(SignOutcome::AppUnavailable, now);
        }
    }

    fn end(&mut self, outcome: SignOutcome, now: i64) {
        self.outcome = Some(outcome);
        // Only the commands that joined it still read an ended confirm request.
        if self.kind == SignKind::ConfirmMac {
            self.expires_at = self.expires_at.min(now);
        }
    }
}

impl QueueState {
    /// The unanswered request `connection` took.
    fn live(
        &mut self,
        connection: u64,
        request_id: &str,
    ) -> Result<&mut QueuedRequest, AnswerRefused> {
        self.requests
            .iter_mut()
            .find(|request| {
                request.id == request_id
                    && request.outcome.is_none()
                    && request.taken_by == Some(connection)
            })
            .ok_or(AnswerRefused::NotLive)
    }

    /// Reserve before releasing the mutex so concurrent callers share the same throttle.
    fn reserve_wake(&mut self, now: Instant) -> bool {
        if self
            .last_hello
            .is_some_and(|hello| now.duration_since(hello) < HELLO_FRESH_FOR)
            || self
                .last_wake
                .is_some_and(|wake| now.duration_since(wake) < MIN_WAKE_INTERVAL)
        {
            return false;
        }
        self.last_wake = Some(now);
        true
    }

    /// Ends confirm requests the app did not take in time, so no later poll or command picks one
    /// up, expires unanswered requests past their expiry and forgets requests well past it.
    fn settle(&mut self, now: i64) {
        for request in &mut self.requests {
            request.end_untaken_confirm(now);
        }
        for request in self
            .requests
            .iter_mut()
            .filter(|request| request.outcome.is_none() && request.expires_at <= now)
        {
            request.outcome = Some(SignOutcome::Expired);
        }
        self.requests
            .retain(|request| request.expires_at + KEEP_AFTER_EXPIRY_SECONDS > now);
    }
}

pub(super) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
mod tests {
    mod vertex;
    use super::{
        unix_now, AnswerRefused, ConfirmState, QueueState, SignKind, SignOutcome, SignQueue,
        CONFIRM_OFFER_SECONDS, HELLO_FRESH_FOR, MIN_WAKE_INTERVAL, TAKE_TIMEOUT,
    };
    use std::time::{Duration, Instant};

    /// [behaviour] A wake is reserved once per interval, and a more recent hello suppresses it.
    #[test]
    fn wake_reservations_are_throttled_even_without_a_hello() {
        let mut state = QueueState::default();
        let now = Instant::now();
        let one_ms = Duration::from_millis(1);
        assert!(state.reserve_wake(now));
        assert!(!state.reserve_wake(now));
        assert!(!state.reserve_wake(now + MIN_WAKE_INTERVAL - one_ms));

        let hello = now + MIN_WAKE_INTERVAL;
        state.last_hello = Some(hello);
        assert!(!state.reserve_wake(hello));
        assert!(!state.reserve_wake(hello + HELLO_FRESH_FOR - one_ms));
        assert!(state.reserve_wake(hello + HELLO_FRESH_FOR));
        assert!(!state.reserve_wake(hello + HELLO_FRESH_FOR));
    }
    #[test]
    fn released_approval_gets_a_new_window_to_reconnect() {
        let queue = SignQueue::default();
        let request = queue
            .enqueue(
                SignKind::Approval {
                    attempt_id: "attempt".into(),
                    approval_id: "approval".into(),
                },
                vec![0],
                unix_now() + 60,
            )
            .unwrap();
        queue.lock().requests[0].queued_at = Instant::now() - TAKE_TIMEOUT;
        assert_eq!(queue.poll(1, false)[0].request_id, request.request_id);
        queue.release(1);
        assert!(queue.approval_outcome(&request.request_id).is_none());
        assert_eq!(queue.poll(2, false)[0].request_id, request.request_id);
    }

    fn confirm(queue: &SignQueue) -> String {
        queue
            .enqueue(
                SignKind::ConfirmMac,
                Vec::new(),
                unix_now() + CONFIRM_OFFER_SECONDS,
            )
            .unwrap()
            .request_id
    }

    /// [behaviour] Every further confirm request joins the open one, at every stage, and all of
    /// them read the same answer. Only an ended one makes room for the next.
    #[test]
    fn confirm_requests_join_the_open_one_and_share_its_answer() {
        let queue = SignQueue::default();
        let id = confirm(&queue);
        assert_eq!(confirm(&queue), id);
        assert_eq!(queue.confirm_state(&id), ConfirmState::Waiting);

        let polled = queue.poll(1, false);
        assert_eq!(polled.len(), 1);
        assert_eq!(polled[0].kind, "confirm_mac");
        assert_eq!(polled[0].payload_b64, "");
        queue.start_check(1, &id).unwrap();
        assert_eq!(confirm(&queue), id);
        assert_eq!(queue.confirm_state(&id), ConfirmState::Checking);

        queue.answer(1, &id, SignOutcome::Confirmed).unwrap();
        assert_eq!(queue.confirm_state(&id), ConfirmState::Confirmed);
        assert_eq!(queue.confirm_state(&id), ConfirmState::Confirmed);
        assert_ne!(confirm(&queue), id);
    }

    /// [behaviour] An offer nobody answers ends at its own expiry; a started check outlives it.
    #[test]
    fn an_unanswered_offer_ends_and_a_started_check_does_not() {
        for started in [false, true] {
            let queue = SignQueue::default();
            let id = confirm(&queue);
            assert_eq!(queue.poll(1, false).len(), 1);
            if started {
                queue.start_check(1, &id).unwrap();
            }
            queue.lock().settle(unix_now() + CONFIRM_OFFER_SECONDS);
            let expected = if started {
                ConfirmState::Checking
            } else {
                ConfirmState::NoAnswer
            };
            assert_eq!(queue.confirm_state(&id), expected);
        }
        let queue = SignQueue::default();
        assert_eq!(queue.confirm_state("sign_unknown"), ConfirmState::NoAnswer);
    }

    /// [behaviour] A lost app never leaves a command waiting: an untaken or returned offer ends as
    /// app unavailable, and a started check ends unfinished instead of being offered again.
    #[test]
    fn a_confirm_request_ends_when_the_app_is_gone() {
        let queue = SignQueue::default();
        let id = confirm(&queue);
        assert_eq!(queue.poll(1, false).len(), 1);
        queue.release(1);
        assert_eq!(queue.confirm_state(&id), ConfirmState::Waiting);
        queue.lock().requests[0].queued_at = Instant::now() - TAKE_TIMEOUT;
        assert_eq!(queue.confirm_state(&id), ConfirmState::AppUnavailable);
        assert!(queue.poll(2, false).is_empty());

        // A command that comes after one nobody waited for opens its own request.
        let left = confirm(&queue);
        queue.lock().requests.last_mut().unwrap().queued_at = Instant::now() - TAKE_TIMEOUT;
        // Nor does an app that comes too late show a window for it.
        assert!(queue.poll(2, false).is_empty());
        let id = confirm(&queue);
        assert_ne!(id, left);
        assert_eq!(queue.poll(2, false).len(), 1);
        queue.start_check(2, &id).unwrap();
        queue.release(2);
        assert_eq!(queue.confirm_state(&id), ConfirmState::Stopped);
        assert!(queue.poll(3, false).is_empty());
    }

    /// [behaviour] A signature never confirms a Mac, and a confirmation never stands in for a
    /// signature or an approval.
    #[test]
    fn each_request_kind_takes_only_its_own_answers() {
        let queue = SignQueue::default();
        let confirm = confirm(&queue);
        let proof = queue
            .enqueue(SignKind::DeviceProof, vec![0], unix_now() + 60)
            .unwrap()
            .request_id;
        let approval = SignKind::Approval {
            attempt_id: "attempt".into(),
            approval_id: "approval".into(),
        };
        let approval = queue
            .enqueue(approval, vec![0], unix_now() + 60)
            .unwrap()
            .request_id;
        assert_eq!(queue.poll(1, false).len(), 3);
        for (id, outcome) in [
            (&confirm, SignOutcome::Signed(vec![1])),
            (&confirm, SignOutcome::NoKey),
            (&proof, SignOutcome::Confirmed),
            (&proof, SignOutcome::Stopped),
            (&approval, SignOutcome::Confirmed),
            (&approval, SignOutcome::NoKey),
        ] {
            assert_eq!(
                queue.answer(1, id, outcome.clone()),
                Err(AnswerRefused::WrongKind),
                "{outcome:?}"
            );
        }
        assert_eq!(queue.start_check(1, &proof), Err(AnswerRefused::WrongKind));
        assert_eq!(queue.start_check(2, &confirm), Err(AnswerRefused::NotLive));
        assert_eq!(queue.confirm_state(&proof), ConfirmState::NoAnswer);
        queue.answer(1, &confirm, SignOutcome::Declined).unwrap();
        assert_eq!(queue.confirm_state(&confirm), ConfirmState::Declined);
    }
}
