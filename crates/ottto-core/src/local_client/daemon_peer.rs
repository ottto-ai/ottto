//! Authenticate the daemon on the connected descriptor before sending control requests.

use anyhow::{ensure, Context, Result};
use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use security_framework::os::macos::code_signing::{
    Flags, GuestAttributes, SecCode, SecRequirement,
};
use security_framework_sys::code_signing::SecStaticCodeRef;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::OnceLock;

// Public Security.framework APIs absent from the sys crate.
unsafe extern "C" {
    static kSecCodeInfoFlags: CFStringRef;
    static kSecCodeInfoUnique: CFStringRef;
    fn SecCodeCopySigningInformation(
        code: SecStaticCodeRef,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> i32;
}

fn own_signature_is_ad_hoc() -> Option<bool> {
    let code = SecCode::for_self(Flags::NONE).ok()?;
    let mut info = std::ptr::null();
    // SAFETY: SecCode.h accepts dynamic code for this call. The output is
    // initialized on success and carries a retained reference.
    let status =
        unsafe { SecCodeCopySigningInformation(code.as_concrete_TypeRef().cast(), 0, &mut info) };
    if status != 0 || info.is_null() {
        return None;
    }
    // SAFETY: the returned dictionary has CFString keys and CFType values. The
    // SDK provides the global constant key under the get rule.
    let info = unsafe { CFDictionary::<CFString, CFType>::wrap_under_create_rule(info) };
    let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoFlags) };
    let flags = info.find(&key)?.downcast::<CFNumber>()?.to_i64()?;
    const AD_HOC: i64 = 0x0002; // kSecCodeSignatureAdhoc, CSCommon.h
    if flags & AD_HOC == 0 {
        return Some(false);
    }
    // Bind the inspected static signing flags to the image actually executing.
    // SAFETY: Security.framework owns this constant.
    let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoUnique) };
    let hash = info.find(&key)?.downcast::<CFData>()?;
    if hash.bytes().len() != 20 {
        return None;
    }
    let hex: String = hash.bytes().iter().map(|b| format!("{b:02x}")).collect();
    let requirement = format!("cdhash H\"{hex}\"")
        .parse::<SecRequirement>()
        .ok()?;
    Some(
        code.check_validity(Flags::NO_NETWORK_ACCESS, &requirement)
            .is_ok(),
    )
}

fn development_client(channel: Option<&str>, ad_hoc: impl FnOnce() -> Option<bool>) -> bool {
    matches!(channel, None | Some("dev" | "preview")) && ad_hoc() == Some(true)
}

pub(super) fn verify(stream: &UnixStream) -> Result<()> {
    static DEVELOPMENT: OnceLock<bool> = OnceLock::new();
    let descriptor = stream.as_raw_fd();
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: descriptor belongs to this live stream and both outputs are writable.
    ensure!(
        unsafe { libc::getpeereid(descriptor, &mut uid, &mut gid) } == 0,
        "could not establish the daemon's user"
    );
    // SAFETY: geteuid takes no arguments and always succeeds.
    ensure!(
        uid == unsafe { libc::geteuid() },
        "daemon belongs to a different user"
    );
    if *DEVELOPMENT.get_or_init(|| {
        development_client(
            option_env!("OTTTO_RELEASE_CHANNEL"),
            own_signature_is_ad_hoc,
        )
    }) {
        return Ok(());
    }
    verify_release_peer(stream)
}

fn verify_release_peer(stream: &UnixStream) -> Result<()> {
    // Darwin mach/message.h defines audit_token_t as eight uint32_t words. The
    // buffer is opaque bytes; interpretation belongs to Security.framework.
    let mut token = [0u8; 32];
    let mut length = token.len() as libc::socklen_t;
    // SAFETY: the socket is still owned by stream; the option length exactly
    // describes the output buffer. Never identify the peer by a numeric PID.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &mut length,
        )
    };
    ensure!(
        status == 0 && length as usize == token.len(),
        "could not establish the daemon's audit identity"
    );
    let bytes = CFData::from_buffer(&token);
    let mut attributes = GuestAttributes::new();
    attributes.set_audit_token(bytes.as_concrete_TypeRef());
    let peer = SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE)
        .context("could not resolve the connected daemon's signing identity")?;
    let team = option_env!("OTTTO_COMPANION_DEFAULT_TEAM_ID").unwrap_or("YRNP9UD7WY");
    ensure!(
        team.len() == 10
            && team
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
        "the daemon signing team is invalid"
    );
    let requirement = format!(
        "identifier \"ottto-service\" and anchor apple generic and certificate leaf[subject.OU] = \"{team}\" \
         and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13]"
    ).parse::<SecRequirement>().context("invalid daemon signing requirement")?;
    peer.check_validity(Flags::NO_NETWORK_ACCESS, &requirement)
        .context("the connected daemon does not satisfy its signing requirement")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_valid_local_development_signature_can_skip_release_peer_verification() {
        for channel in [None, Some("dev"), Some("preview")] {
            assert!(development_client(channel, || Some(true)));
            assert!(!development_client(channel, || Some(false)));
            assert!(!development_client(channel, || None));
        }
        for channel in ["stable", "stable-candidate", "", "unknown"] {
            assert!(!development_client(Some(channel), || panic!(
                "packaged client consulted its on-disk signature"
            )));
        }
    }

    #[test]
    fn release_verification_rejects_an_ordinary_test_process() {
        let (client, _server) = UnixStream::pair().expect("isolated fixture");
        assert!(verify_release_peer(&client).is_err());
    }
}
