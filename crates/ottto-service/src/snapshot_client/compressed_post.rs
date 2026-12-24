//! Send small relay uploads as gzip when it saves bytes on the wire.

use super::{gzip, relay_sent};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};

static JSON_UPLOAD_GZIP: AtomicBool = AtomicBool::new(true);
const MIN_GZIP_BYTES: usize = 512;

type HttpResult = Result<ureq::Response, ureq::Error>;

pub(super) fn send_json(
    token: &str,
    request: ureq::Request,
    value: &impl Serialize,
) -> anyhow::Result<HttpResult> {
    let plain =
        serde_json::to_vec(value).map_err(|_| anyhow::anyhow!("serialize JSON upload failed"))?;
    Ok(send_json_bytes(token, request, &plain))
}

#[expect(clippy::result_large_err, reason = "preserve ureq's send result")]
pub(super) fn send_json_bytes(token: &str, request: ureq::Request, plain: &[u8]) -> HttpResult {
    let request = request.set("Content-Type", "application/json");
    if plain.len() >= MIN_GZIP_BYTES
        && JSON_UPLOAD_GZIP.load(Ordering::Relaxed)
        && let Some(encoded) = gzip(plain)
        && encoded.len() + "Content-Encoding: gzip\r\n".len() < plain.len()
    {
        let sent = relay_sent(
            token,
            request.set("Content-Encoding", "gzip").send_bytes(&encoded),
        );
        // The caller owns retries. Only change how future requests are sent.
        if matches!(&sent, Err(ureq::Error::Status(415, _)))
            && JSON_UPLOAD_GZIP.swap(false, Ordering::Relaxed)
        {
            eprintln!("ottto-service: JSON upload gzip disabled for this process because the backend refused the encoded body.");
        }
        return sent;
    }
    relay_sent(token, request.send_bytes(plain))
}

#[cfg(test)]
pub(super) mod tests;
