use super::*;
use crate::control::app_work::AppWork;
use std::cell::Cell;

struct Live(Cell<bool>);
impl AppWork for Live {
    fn live(&self) -> bool {
        self.0.get()
    }
    fn begin(&self) -> bool {
        self.live()
    }
}

#[test]
fn xpc_mach_cancelled_scan_starts_no_refresh_or_retry_after_cancellation() {
    for cancel_in_refresh in [false, true] {
        let work = Live(Cell::new(true));
        let requests = Cell::new(0);
        let refreshes = Cell::new(0);
        let mut credentials = SetupRunCredentials {
            setup_run_token: "initial".into(),
            connection: LocalConnectionBinding {
                setup_run_id: "fixture".into(),
                setup_run_token_expires_at: String::new(),
                machine_id: None,
                claim_code: None,
                api_base_url: "https://fixture.invalid".into(),
            },
        };
        let result = setup_run_request_with_live_refresh(
            &mut credentials,
            Some(&work),
            |_, _| {
                requests.set(requests.get() + 1);
                if !cancel_in_refresh {
                    work.0.set(false);
                }
                Err::<(), _>(LocalApiError::Backend(crate::BackendErrorDetails {
                    kind: crate::BackendErrorKind::Rejected,
                    endpoint: "fixture".into(),
                    status: Some(401),
                    body_excerpt: None,
                    reason_code: None,
                }))
            },
            |connection| {
                refreshes.set(refreshes.get() + 1);
                work.0.set(false);
                Ok(RefreshedSetupRunToken {
                    run: None,
                    setup_run_token: "refreshed".into(),
                    connection: connection.clone(),
                })
            },
        );
        assert!(matches!(result, Err(LocalApiError::TimedOut(_))));
        assert_eq!(requests.get(), 1);
        assert_eq!(refreshes.get(), usize::from(cancel_in_refresh));
        assert_eq!(
            credentials.setup_run_token,
            if cancel_in_refresh {
                "refreshed"
            } else {
                "initial"
            }
        );
    }
}
