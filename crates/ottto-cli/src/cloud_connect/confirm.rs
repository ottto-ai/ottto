//! Waiting for a person to confirm this Mac in the Ottto app before its first cloud connection.
//! The app shows the request and runs the check. This side only reads where it stands, and the
//! caller goes on only when the server says this Mac has a key.

use super::{call, invalid_server, progress, sleep_until, string, Failure, POLL_INTERVAL};
use crate::{Invocation, OutputMode};
use ottto_protocol::LocalControlCommand as Command;
use serde_json::{json, Value};
use std::time::Instant;

/// The reason when the person said no.
pub(super) const TURNED_OFF: &str = "turned_off";

pub(super) fn confirm_mac(invocation: &Invocation, deadline: Instant) -> Result<(), Failure> {
    follow(
        |confirm_id| {
            call(invocation, deadline, |_| Command::CloudConnectConfirmMac {
                confirm_id: confirm_id.map(str::to_owned),
            })
        },
        || sleep_until(deadline, POLL_INTERVAL),
        |stage, line| {
            progress(invocation, stage, json!({"where": "mac"}));
            if invocation.output_mode == OutputMode::Human {
                println!("{line}");
            }
        },
    )
}

/// Opens or joins the request, then reads it until it ends.
fn follow(
    mut ask: impl FnMut(Option<&str>) -> Result<Value, Failure>,
    mut pause: impl FnMut() -> Result<(), Failure>,
    mut show: impl FnMut(&str, &str),
) -> Result<(), Failure> {
    let mut reply = ask(None)?;
    let id = string(&reply, "confirm_id")
        .ok_or_else(invalid_server)?
        .to_owned();
    let mut shown = "";
    loop {
        let (stage, line) = match string(&reply, "state") {
            Some("waiting") => (
                "confirm_mac_required",
                "Look for the Ottto window on this Mac and confirm this Mac there.",
            ),
            Some("checking") => (
                "confirming_mac",
                "Finish confirming this Mac in your browser and in the Ottto app.",
            ),
            Some("confirmed") => return Ok(()),
            Some("declined") => {
                return Err(not_confirmed(
                    TURNED_OFF,
                    "Coding agents can't connect AWS from this Mac. The person can turn this on in the Ottto app under Connections. Don't retry.",
                ))
            }
            Some("stopped") => return Err(check_stopped()),
            Some("no_answer") => {
                return Err(not_confirmed(
                    "no_answer",
                    "Nobody confirmed this Mac. Ask the person to look for the Ottto window, then run this again.",
                ))
            }
            _ => return Err(invalid_server()),
        };
        if stage != shown {
            show(stage, line);
            shown = stage;
        }
        pause()?;
        reply = ask(Some(&id))?;
    }
}

pub(super) fn check_stopped() -> Failure {
    not_confirmed(
        "check_stopped",
        "This Mac is not confirmed: the check was stopped, or this Mac was registered again before it was used. Ask the person; if they agree, run this again.",
    )
}

fn not_confirmed(reason: &str, message: &str) -> Failure {
    let mut error = Failure::new("keys_not_enrolled", message, "set_up_on_mac");
    error.reason = Some(reason.into());
    error
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plays the service's answers and returns the outcome, the ids asked for and the stages shown.
    fn play(states: &[&str]) -> (Result<(), Failure>, Vec<Option<String>>, Vec<String>) {
        let mut states = states.iter();
        let (mut asked, mut stages) = (Vec::new(), Vec::new());
        let outcome = follow(
            |id| {
                asked.push(id.map(str::to_owned));
                let state = states.next().expect("asked after the request ended");
                Ok(json!({"confirm_id": "sign_7", "state": state}))
            },
            || Ok(()),
            |stage, _| stages.push(stage.to_owned()),
        );
        (outcome, asked, stages)
    }

    /// [behaviour] Only the first ask opens a request. Every later one reads that request, so a
    /// refusal never turns into a second window.
    #[test]
    fn one_run_opens_one_request_and_shows_each_stage_once() {
        let (outcome, asked, stages) =
            play(&["waiting", "waiting", "checking", "checking", "confirmed"]);
        outcome.unwrap();
        assert_eq!(asked[0], None);
        assert!(asked[1..].iter().all(|id| id.as_deref() == Some("sign_7")));
        assert_eq!(stages, ["confirm_mac_required", "confirming_mac"]);
    }

    /// [behaviour] Every ending keeps the code and next action older readers know, is not
    /// retryable, and says which one it was.
    #[test]
    fn every_ending_is_final_and_keeps_the_known_code() {
        for (state, reason) in [
            ("declined", "turned_off"),
            ("stopped", "check_stopped"),
            ("no_answer", "no_answer"),
        ] {
            let error = play(&["waiting", state]).0.unwrap_err();
            assert_eq!(error.reason.as_deref(), Some(reason));
            let mut error = super::super::normalize_error(error);
            let args = super::super::tests::connect_args(&[]);
            let result = super::super::ResultState {
                request_id: Some("start".into()),
                ..Default::default()
            };
            // Nothing invites a repeat after a no.
            let resume = super::super::resume_after(&args, OutputMode::Json, &mut error, &result);
            assert_eq!(resume.is_some(), reason != TURNED_OFF);
            assert_eq!(error.code, "keys_not_enrolled");
            assert_eq!(error.next_action, "set_up_on_mac");
            assert!(!error.retryable);
            assert_eq!(super::super::exit_code(&error), 60);
        }
        let error = play(&["something_new"]).0.unwrap_err();
        assert_eq!(error.code, "invalid_server_field");
    }
}
