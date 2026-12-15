//! Dispatch the one ordinary command delivered by the app operation listener.
use crate::control::app_work::AppWork;
use crate::LocalDaemon;
use ottto_protocol::{LocalControlCommand, LocalControlRequest, LocalControlResponse};
use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_void, CStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub(super) fn scope(state: &Path) -> Option<String> {
    let absolute: PathBuf = std::path::absolute(state).ok()?.components().collect();
    Some(format!(
        "{:x}",
        Sha256::digest(absolute.to_str()?.as_bytes())
    ))
}

unsafe extern "C" {
    fn ottto_app_work_live(channel: *mut c_void) -> bool;
    fn ottto_app_work_queue_setup(channel: *mut c_void) -> bool;
    fn ottto_app_work_begin(channel: *mut c_void, setup: bool) -> bool;
}

struct ChannelWork {
    channel: *mut c_void,
    setup: bool,
}
// SAFETY: the Objective-C caller retains the channel until the joined worker returns.
// Its work-state accessors synchronize with cancellation on the XPC dispatch queue.
unsafe impl Send for ChannelWork {}
impl AppWork for ChannelWork {
    fn live(&self) -> bool {
        unsafe { ottto_app_work_live(self.channel) }
    }
    fn begin(&self) -> bool {
        unsafe { ottto_app_work_begin(self.channel, self.setup) }
    }
}

pub(super) extern "C" fn check_path(path: *const c_char) -> bool {
    if path.is_null() {
        return false;
    }
    std::panic::catch_unwind(|| {
        // The C caller keeps its signed message's filesystem representation live.
        let path = Path::new(std::ffi::OsStr::from_bytes(
            unsafe { CStr::from_ptr(path) }.to_bytes(),
        ));
        crate::control::trusted_companion_location(path)
    })
    .unwrap_or(false)
}

fn decode(bytes: &[u8]) -> Option<LocalControlRequest> {
    if bytes.len() > 65536 {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

pub(super) extern "C" fn process(
    bytes: *const c_char,
    len: usize,
    channel: *mut c_void,
    daemon: *mut c_void,
) -> *mut c_char {
    if bytes.is_null() || channel.is_null() || daemon.is_null() || len > 65536 {
        return std::ptr::null_mut();
    }
    std::panic::catch_unwind(|| {
        // The XPC worker owns the message and channel until this callback returns.
        let request = decode(unsafe { std::slice::from_raw_parts(bytes.cast(), len) })?;
        let setup = matches!(request.command, LocalControlCommand::Setup { .. });
        let work = ChannelWork { channel, setup };
        let daemon = unsafe { &*daemon.cast::<LocalDaemon>() }.clone();
        let busy = setup && !unsafe { ottto_app_work_queue_setup(channel) };
        // Control requests use the service control stack budget, including
        // requests originating on a smaller libdispatch worker stack.
        let json = super::join_worker("ottto-app-operation", move || {
            let response = if busy {
                LocalControlResponse {
                    request_id: request.request_id,
                    ok: false,
                    payload: None,
                    error: Some(ottto_protocol::CliError {
                        code: ottto_protocol::CliErrorCode::TimedOut,
                        message: "The setup service is busy. Try again.".into(),
                        retryable: true,
                        details: [(
                            "reason_code".into(),
                            ottto_protocol::RedactedValue::String(
                                "protected_control_not_executed".into(),
                            ),
                        )]
                        .into(),
                    }),
                }
            } else {
                crate::control::handle_app_handoff(&daemon, request, &work)
            };
            serde_json::to_string(&response).expect("serializable local control response")
        })?;
        Some(super::c_string_or_null(&json))
    })
    .ok()
    .flatten()
    .unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
pub(super) fn test_exchange(
    daemon: &LocalDaemon,
    command: LocalControlCommand,
) -> LocalControlResponse {
    struct Live;
    impl AppWork for Live {
        fn live(&self) -> bool {
            true
        }
        fn begin(&self) -> bool {
            true
        }
    }
    let request = LocalControlRequest {
        request_id: "fixture-app".into(),
        protocol_version: ottto_protocol::expected_local_control_protocol_version(&command),
        client_kind: Some(ottto_protocol::LocalClientKind::CompanionApp),
        client_install_owner: None,
        token: None,
        command,
    };
    let decoded = decode(&serde_json::to_vec(&request).unwrap()).unwrap();
    crate::control::handle_app_handoff(daemon, decoded, &Live)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_depends_on_normalized_state_directory() {
        let digest = scope(Path::new("/tmp/ottto/state")).unwrap();
        assert!(digest.starts_with("4fbb1c3ad7def39d"));
        assert_eq!(scope(Path::new("/tmp//ottto/./state/")).unwrap(), digest);
        assert_ne!(scope(Path::new("/tmp/ottto/other")).unwrap(), digest);
    }

    #[test]
    fn app_location_and_request_size_are_checked() {
        assert!(!check_path(c"/unrelated/path/Fixture.app".as_ptr()));
        let message = br#"{"command":"status","protocol_version":15,"request_id":"fixture"}"#;
        let mut bytes = message.to_vec();
        bytes.resize(65536, b' ');
        assert!(decode(&bytes).is_some());
        bytes.push(b' ');
        assert!(decode(&bytes).is_none());
    }

    #[test]
    fn ordinary_status_remains_outside_the_app_operation_channel() {
        let response = test_exchange(
            &super::super::tests::daemon(),
            LocalControlCommand::Status {
                refresh_agent_status: false,
                retry_relay_authorization: false,
            },
        );
        assert_eq!(
            response.error.unwrap().code,
            ottto_protocol::CliErrorCode::PermissionDenied
        );
    }
}

#[cfg(test)]
#[test]
fn xpc_mach_native_channel_limits_and_single_operation() {
    use std::process::Command;
    let scratch = crate::test_scratch::ScratchDir::new("control-channel");
    let executable = scratch.as_ref().join("channel-fixture");
    let compiled = Command::new("/usr/bin/clang")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-fblocks",
            "-fobjc-arc",
            "-mmacosx-version-min=12.0",
            "-framework",
            "Foundation",
            "-framework",
            "Security",
            "tests/native/app_operation_channel.m",
            "-o",
        ])
        .arg(&executable)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert!(Command::new(executable).status().unwrap().success());
}
