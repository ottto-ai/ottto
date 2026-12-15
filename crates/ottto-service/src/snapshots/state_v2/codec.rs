//! Shared dictionary-free zstd codec, with JSON validation for graph records.
use super::*;
use anyhow::{ensure, Context};
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::cell::RefCell;

pub(super) const MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];
thread_local! {
    static ENCODER: RefCell<Option<zstd::bulk::Compressor<'static>>> = const { RefCell::new(None) };
    static DECODER: RefCell<zstd::zstd_safe::DCtx<'static>> = RefCell::new(zstd::zstd_safe::DCtx::create());
}
pub(super) struct Bytes<'a>(pub &'a [u8]);
impl Value for Bytes<'_> {
    fn write(&self, out: &mut dyn Write) -> Result<()> {
        out.write_all(self.0)?;
        Ok(())
    }
}
pub(super) struct Limited<W> {
    pub inner: W,
    pub len: u64,
    pub cap: u64,
}
impl<W: Write> Write for Limited<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let next = self
            .len
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= self.cap)
            .ok_or_else(|| std::io::Error::other("state_v2_value_admission"))?;
        self.inner.write_all(bytes)?;
        self.len = next;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
pub(super) fn capture(value: &dyn Value, cap: u64) -> Result<Vec<u8>> {
    let mut out = Limited {
        inner: Vec::new(),
        len: 0,
        cap,
    };
    value.write(&mut out)?;
    Ok(out.inner)
}
pub(super) fn json<T: Serialize + ?Sized>(value: &T, cap: u64) -> Result<Vec<u8>> {
    let mut out = Limited {
        inner: Vec::new(),
        len: 0,
        cap,
    };
    serde_json::to_writer(&mut out, value)?;
    Ok(out.inner)
}
pub(super) fn encode(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() < 512 {
        return Ok(bytes.to_vec());
    }
    ENCODER.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = Some(zstd::bulk::Compressor::new(1)?);
        }
        let compressed = slot
            .as_mut()
            .context("state_v2_zstd_context")?
            .compress(bytes)?;
        Ok(if compressed.len() < bytes.len() {
            compressed
        } else {
            bytes.to_vec()
        })
    })
}
/// Expand one binary frame within the caller's raw-output and window bound.
pub(super) fn expand_frame(bytes: &[u8], cap: u64) -> Result<Vec<u8>> {
    DECODER.with(|context| -> Result<Vec<u8>> {
        let mut context = context.borrow_mut();
        context
            .reset(zstd::zstd_safe::ResetDirective::SessionOnly)
            .map_err(|_| anyhow::anyhow!("state_v2_zstd_reset"))?;
        let mut decoder = zstd::stream::read::Decoder::with_context(bytes, &mut context);
        decoder.window_log_max(cap.next_power_of_two().ilog2().clamp(10, 26))?;
        let mut out = Vec::new();
        decoder.take(cap + 1).read_to_end(&mut out)?;
        super::telemetry::decoder_context(|| context.sizeof());
        ensure!(out.len() as u64 <= cap, "state_v2_value_admission");
        Ok(out)
    })
}
pub(super) fn expand(bytes: &[u8], cap: u64) -> Result<Vec<u8>> {
    Ok(expand_borrowed(bytes, cap)?.into_owned())
}
/// `expand`, borrowing a plain value instead of copying it.
fn expand_borrowed(bytes: &[u8], cap: u64) -> Result<Cow<'_, [u8]>> {
    let json = if bytes.starts_with(MAGIC) {
        Cow::Owned(expand_frame(bytes, cap)?)
    } else {
        ensure!(bytes.len() as u64 <= cap, "state_v2_value_admission");
        Cow::Borrowed(bytes)
    };
    json_start(&json)?;
    Ok(json)
}
/// `expand`, consuming the stored bytes: a plain value moves, and a frame's
/// stored bytes are released as soon as it is expanded.
pub(super) fn expand_owned(bytes: Vec<u8>, cap: u64) -> Result<Vec<u8>> {
    if bytes.starts_with(MAGIC) {
        return expand(&bytes, cap);
    }
    ensure!(bytes.len() as u64 <= cap, "state_v2_value_admission");
    json_start(&bytes)?;
    Ok(bytes)
}
fn json_start(json: &[u8]) -> Result<()> {
    ensure!(
        matches!(
            json.iter().copied().find(|b| !b.is_ascii_whitespace()),
            Some(b'{' | b'[' | b'"' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n')
        ),
        "state_v2_value_codec"
    );
    Ok(())
}
pub(super) fn digest(json: &[u8]) -> [u8; 16] {
    use sha2::Digest;
    let mut h = value_digest_start(1);
    h.update(json);
    integrity(h)
}
/// Physical storage also holds opaque raw holds and binary Tail values; only
/// other rows' zstd frames expand.
pub(super) fn stored_digest(key: &RowKey, version: u32, bytes: &[u8]) -> Result<[u8; 16]> {
    Ok(verified_digest(key, version, bytes)?.0)
}
/// `stored_digest`, also returning the expansion it hashed, if any: exactly
/// `expand(bytes, value_cap(key))`, so a reader can decode it without a
/// second expansion.
pub(super) fn verified_digest(
    key: &RowKey,
    version: u32,
    bytes: &[u8],
) -> Result<([u8; 16], Option<Vec<u8>>)> {
    use sha2::Digest;
    let mut h = value_digest_start(version);
    let opaque = matches!(key,RowKey::Record{kind,..} if kind.name().starts_with("raw_hold."))
        || tail::owned(key);
    let expanded = if !matches!(key, RowKey::Meta(_)) && !opaque && bytes.starts_with(MAGIC) {
        let json = expand(bytes, value_cap(key))?;
        h.update(&json);
        Some(json)
    } else {
        h.update(bytes);
        None
    };
    Ok((integrity(h), expanded))
}
pub(super) fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8], cap: u64) -> Result<T> {
    Ok(exact_json(expand_borrowed(bytes, cap)?)?.0)
}
/// `strict_json` plus value equality, sharing one parse of each side. Also
/// returns the value's compact serialization, which the equality check proved.
/// An owned input is released before that re-encode, unless a dropped retired
/// leaf makes it the returned seed.
pub(super) fn exact_json<T: DeserializeOwned + Serialize>(
    json: Cow<'_, [u8]>,
) -> Result<(T, Vec<u8>)> {
    let (value, observed, original, retired) = guarded::<T>(&json)?;
    let len = json.len();
    // A dropped retired leaf leaves the stored row unlike the value; commit the
    // seed to the stored bytes so the next save rewrites the row without it.
    let seed = retired.then_some(json);
    // Same bytes as `serde_json::to_vec`. Sized from the input, which a
    // canonical value rarely exceeds, so it does not grow by doubling.
    let mut canonical = Vec::with_capacity(len);
    serde_json::to_writer(&mut canonical, &value)?;
    let restored: serde_json::Value = serde_json::from_slice(&canonical)?;
    key_coverage(&original, &restored, &observed, &mut Vec::new())?;
    ensure!(original == restored, "state_v2_noncanonical_value");
    Ok((value, seed.map_or(canonical, Cow::into_owned)))
}
/// Existing v1 deserializers include opaque RawValue and flatten boundaries.
/// Validate the consumed key coverage too, so those boundaries cannot hide an
/// ignored field. Values are never compared: v1's intentional defaults stand.
pub(super) fn strict_json<T: DeserializeOwned + Serialize>(json: &[u8]) -> Result<T> {
    let (value, observed, before, _) = guarded::<T>(json)?;
    let after: serde_json::Value = serde_json::from_slice(&serde_json::to_vec(&value)?)?;
    key_coverage(&before, &after, &observed, &mut Vec::new())?;
    Ok(value)
}
/// Retired leaves of individually decoded rows, by path from the row root.
/// Decode drops each before the strict and exact checks (v2 reads and v1
/// import); nothing writes one again. Any other unknown or noncanonical key
/// still refuses.
fn retired_leaves<T>() -> &'static [&'static [&'static str]] {
    use std::any::type_name;
    let row = type_name::<T>();
    if row == type_name::<crate::snapshots::upload_context_receipt::ProofState>() {
        // 0.1.215 writes it every source cycle. It is now decode-only.
        &[&["direction"]]
    } else if row == type_name::<Option<crate::snapshots::ScanTraversalCheckpoint>>() {
        // 0.1.208-0.1.215 stored these retired counters while nonzero. The
        // residue's blocked ids went with the Codex state-only fallback.
        &[
            &["counts", "listing_owed_pace_evicted"],
            &["counts", "caps", "inventory_hold_keys_discarded"],
            &["residue", "blocked_session_ids"],
            &["codex_parent_resolution_retry_required"],
            &["counts", "parent_unresolvable"],
            &["counts", "caps", "boundary_overflow_events"],
            &["counts", "caps", "parent_signature_clear_events"],
            &["counts", "caps", "parent_ref_refusals"],
        ]
    } else if row == type_name::<crate::snapshots::TerminalJsonlDisposition>() {
        &[&["loss", "over_line_cap_count"]]
    } else if row == type_name::<Option<crate::snapshots::ScanResidueWitness>>() {
        // Retired with the Codex state-only fallback.
        &[&["codex_state_only_blocked_session_ids"]]
    } else if row == type_name::<crate::snapshots::Shared<crate::snapshots::ScanIndexEntry>>() {
        // An older store marks a file whose census evidence was owed; that
        // census is retired, so the bit is dropped.
        &[&["evidence_owed"]]
    } else if row
        == type_name::<
            crate::snapshots::ProgressPoint<
                crate::snapshots::claude_request_identity::AcceptedSession,
            >,
        >()
    {
        // Identity hints stored while a server advertised the removed
        // retained-identity contract; that contract's removal retired its proof fields.
        &[&["accepted", "proved"], &["accepted", "missing"]]
    } else {
        &[]
    }
}
/// The guarded decode both checks share, of the input without retired leaves.
/// Also returns that input's value and whether a retired leaf was dropped.
fn guarded<T: DeserializeOwned>(
    json: &[u8],
) -> Result<(T, super::ignored::Observed, serde_json::Value, bool)> {
    fn object<'v>(
        value: &'v mut serde_json::Value,
        path: &[&str],
    ) -> Option<&'v mut serde_json::Map<String, serde_json::Value>> {
        path.iter()
            .try_fold(value, |v, k| v.get_mut(*k))?
            .as_object_mut()
    }
    let mut input: serde_json::Value = serde_json::from_slice(json)?;
    let mut retired = false;
    for path in retired_leaves::<T>() {
        let (key, parents) = path.split_last().expect("nonempty path");
        let Some(parent) = object(&mut input, parents) else {
            continue;
        };
        if parent.remove(*key).is_none() {
            continue;
        }
        retired = true;
        // `caps` is omitted when empty, so a retired leaf can be its last.
        if let (true, [grand @ .., last]) = (parent.is_empty(), parents) {
            if let Some(map) = object(&mut input, grand) {
                map.remove(*last);
            }
        }
    }
    let stripped = retired.then(|| serde_json::to_vec(&input)).transpose()?;
    // Decode refusal members from their original bytes so serde still sees
    // duplicate fields. Omit the same two direct keys from the coverage check.
    let retired_member_fields: &[&str] = if std::any::type_name::<T>()
        == std::any::type_name::<
            std::collections::BTreeMap<String, crate::snapshots::SnapshotQuarantineRecord>,
        >() {
        &["reconstruction_contract", "contract_retry_claims"]
    } else {
        &[]
    };
    if !retired_member_fields.is_empty()
        && let Some(records) = input.as_object_mut()
    {
        for record in records
            .values_mut()
            .filter_map(serde_json::Value::as_object_mut)
        {
            for key in retired_member_fields {
                retired |= record.remove(*key).is_some();
            }
        }
    }
    let mut de = serde_json::Deserializer::from_slice(stripped.as_deref().unwrap_or(json));
    let (value, observed) = super::ignored::deserialize::<T, _>(&mut de, retired_member_fields)?;
    de.end()?;
    Ok((value, observed, input, retired))
}
fn key_coverage(
    before: &serde_json::Value,
    after: &serde_json::Value,
    observed: &super::ignored::Observed,
    path: &mut Vec<String>,
) -> Result<()> {
    match (before, after) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
            for (key, value) in a {
                if let Some(next) = b.get(key) {
                    path.push(key.clone());
                    key_coverage(value, next, observed, path)?;
                    path.pop();
                } else {
                    // The derived deserializer consumed a known alias or a
                    // default field omitted by its serializer. Opaque decoders
                    // have no observed fields and must retain every input key.
                    ensure!(
                        observed
                            .fields
                            .get(path)
                            .is_some_and(|fields| fields.contains(&key.as_str())),
                        "state_v2_ignored_field"
                    );
                    let mut child = path.clone();
                    child.push(key.clone());
                    let opaque = observed.opaque.iter().any(|p| p.starts_with(&child));
                    // A fully visited typed alias/conversion cannot hide an
                    // unknown key: ignored_any already refused it. Opaque
                    // reparses still have to preserve nonempty containers.
                    let nonempty = match value {
                        serde_json::Value::Object(m) => !m.is_empty(),
                        serde_json::Value::Array(a) => !a.is_empty(),
                        _ => false,
                    };
                    ensure!(
                        !nonempty
                            || !opaque
                            || path.is_empty() && key == "claude_desktop_store_inventory",
                        "state_v2_ignored_field"
                    );
                }
            }
        }
        (serde_json::Value::Array(a), serde_json::Value::Array(b)) => {
            ensure!(a.len() == b.len(), "state_v2_ignored_field");
            for (n, (a, b)) in a.iter().zip(b).enumerate() {
                path.push(n.to_string());
                key_coverage(a, b, observed, path)?;
                path.pop();
            }
        }
        (serde_json::Value::Array(_), serde_json::Value::Object(_))
            if observed.fields.contains_key(path)
                && !observed.opaque.iter().any(|p| p.starts_with(path)) => {}
        (serde_json::Value::Object(_) | serde_json::Value::Array(_), _) => {
            anyhow::bail!("state_v2_ignored_field")
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
pub(super) struct Encoder<W> {
    out: W,
    json: Limited<Vec<u8>>,
}
#[cfg(test)]
impl<W: Write> Encoder<W> {
    pub(super) fn new(out: W) -> Self {
        Self {
            out,
            json: Limited {
                inner: Vec::new(),
                len: 0,
                cap: VALUE_BYTES,
            },
        }
    }
    pub(super) fn finish(mut self) -> Result<W> {
        self.out.write_all(&encode(&self.json.inner)?)?;
        Ok(self.out)
    }
}
#[cfg(test)]
impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.json.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
#[cfg(test)]
pub(super) fn unpack(mut input: impl Read, out: &mut dyn Write) -> Result<()> {
    let mut raw = Vec::new();
    input.by_ref().take(VALUE_BYTES + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64 <= VALUE_BYTES, "state_v2_value_admission");
    out.write_all(&expand(&raw, VALUE_BYTES)?)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    /// [format] stored bytes never exceed JSON, restore exactly, keep the
    /// logical digest and decode only within the cap.
    #[test]
    fn stored_bytes_restore_exactly_with_logical_digest_and_bounded_decode() {
        for len in [0, 4096] {
            let json = serde_json::to_vec(&"x".repeat(len)).unwrap();
            let stored = encode(&json).unwrap();
            assert!(stored.len() <= json.len());
            assert_eq!(expand(&stored, json.len() as u64).unwrap(), json);
            assert!(expand(&stored, json.len() as u64 - 1).is_err());
            let key = RowKey::record("file.progress", b"synthetic", 1).unwrap();
            assert_eq!(stored_digest(&key, 1, &stored).unwrap(), digest(&json));
        }
        for raw in [b"binary".as_slice(), b"(json)", MAGIC, &[0x28, 0xb5, 0x2f]] {
            assert!(decode::<serde_json::Value>(raw, 1024).is_err());
        }
    }
    /// [format] Binary frames reject truncation, corruption, excessive windows
    /// and output, even when the physical frame is tiny and has no size field.
    #[test]
    fn binary_frames_are_bounded_independently_of_physical_length() {
        const CAP: u64 = 16 * 1024 * 1024;
        let raw = vec![0; 1024];
        let encoded = encode(&raw).unwrap();
        assert_eq!(expand_frame(&encoded, CAP).unwrap(), raw);
        assert!(
            expand(&encoded, CAP).is_err(),
            "JSON guard remains separate"
        );
        assert!(expand_frame(&encoded[..encoded.len() - 1], CAP).is_err());
        let mut corrupt = encoded.clone();
        corrupt[0] ^= 1;
        assert!(expand_frame(&corrupt, CAP).is_err());
        // Unknown content size, 16 MiB window, RLE blocks of at most 128 KiB.
        let mut frame = MAGIC.to_vec();
        frame.extend_from_slice(&[0, 0x70]);
        for _ in 0..128 {
            frame.extend_from_slice(&(((128_u32 * 1024) << 3) | 2).to_le_bytes()[..3]);
            frame.push(0);
        }
        frame.extend_from_slice(&[11, 0, 0, 0]); // last RLE block: one extra byte
        assert!(frame.len() < 1024);
        assert!(expand_frame(&frame, CAP)
            .unwrap_err()
            .to_string()
            .contains("state_v2_value_admission"));
        // Same valid short frame with a window larger than the decode bound.
        let mut window = MAGIC.to_vec();
        window.extend_from_slice(&[0, 0x80, 11, 0, 0, 0]);
        assert!(expand_frame(&window, CAP).is_err());
        // The same window with a declared content size (1024 bytes, one RLE
        // block): output room for the whole frame must not skip the window
        // check, so it refuses with zstd's window error too.
        let mut known = MAGIC.to_vec();
        known.extend_from_slice(&[0x80, 0x80, 0, 4, 0, 0, 3, 0x20, 0, 0]);
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&known)
                .ok()
                .flatten(),
            Some(1024)
        );
        for frame in [&window, &known] {
            assert!(expand_frame(frame, CAP)
                .unwrap_err()
                .to_string()
                .contains("Frame requires too much memory for decoding"));
        }
        assert_eq!(
            expand_frame(&encoded, CAP).unwrap(),
            raw,
            "context reusable after refusal"
        );
    }
    /// [format] generic and exact guards reject nested ignored fields, opaque
    /// census keys and noncanonical values.
    #[test]
    fn generic_guard_rejects_nested_ignored_fields_and_opaque_census_keys() {
        #[derive(Serialize, Deserialize)]
        struct Child {
            count: u64,
        }
        #[derive(Serialize, Deserialize)]
        struct Parent {
            child: Child,
        }
        assert!(strict_json::<Parent>(br#"{"child":{"count":0,"owed":true}}"#).is_err());
        assert!(strict_json::<Parent>(br#"{"child":{"count":0}}"#).is_ok());
        let error =
            exact_json::<Parent>(Cow::Borrowed(br#"{"child":{"count":0,"owed":true}}"#)).err();
        assert!(error
            .unwrap()
            .to_string()
            .contains("state_v2_ignored_field"));
        // A consumed field the serializer omits passes the key guard only.
        #[derive(Serialize, Deserialize)]
        struct Sparse {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            maybe: Option<u64>,
        }
        assert!(strict_json::<Sparse>(br#"{"maybe":null}"#).is_ok());
        let error = exact_json::<Sparse>(Cow::Borrowed(br#"{"maybe":null}"#)).err();
        assert_eq!(error.unwrap().to_string(), "state_v2_noncanonical_value");
        assert!(strict_json::<ScanIndex>(
            br#"{"schema_version":2,"files":{},"claude_request_census":{"~lost":{}}}"#
        )
        .is_err());
    }
    /// [format] Strict v2 decode still admits the retired upload-context
    /// direction and drops it.
    #[test]
    fn strict_proof_state_admits_retired_direction() {
        use crate::snapshots::upload_context_receipt::ProofState;
        let old = br#"{"direction":{"policy":[true,false,false,false,false],
            "context":null,"previous_context":"a","last_change_mask":2}}"#;
        let proof = strict_json::<ProofState>(old).unwrap();
        assert_eq!(serde_json::to_string(&proof).unwrap(), "{}");
    }
    /// [behaviour] An older build's traversal row holding the
    /// retired counters loads, re-encodes without them, and seeds the stored bytes so
    /// the next save rewrites the row; a live sibling counter stays.
    #[test]
    fn retired_traversal_counters_load_and_reencode_without_them() {
        use crate::snapshots::ScanTraversalCheckpoint as Checkpoint;
        let current = Some(crate::snapshots::tests::traversal_checkpoint());
        let mut row = serde_json::to_value(&current).unwrap();
        row["counts"]["listing_owed_pace_evicted"] = 3.into();
        row["counts"]["caps"] = serde_json::json!({"inventory_hold_keys_discarded": 4});
        let old = serde_json::to_vec(&row).unwrap();
        let (loaded, seed) = exact_json::<Option<Checkpoint>>(Cow::Borrowed(&old)).unwrap();
        let reencoded = serde_json::to_vec(&loaded).unwrap();
        assert_eq!(reencoded, serde_json::to_vec(&current).unwrap());
        assert_eq!(seed, old);
        assert!(strict_json::<Option<Checkpoint>>(&old).is_ok());
        row["counts"]["caps"]["price_trace_row_limit_hits"] = 5.into();
        let old = serde_json::to_vec(&row).unwrap();
        let (loaded, _) = exact_json::<Option<Checkpoint>>(Cow::Borrowed(&old)).unwrap();
        let caps = &serde_json::to_value(&loaded).unwrap()["counts"]["caps"];
        assert_eq!(caps, &serde_json::json!({"price_trace_row_limit_hits": 5}));
    }
    /// [format] A file.progress row an older build stored with the retired
    /// `evidence_owed` bit loads without it and seeds the stored bytes, so the
    /// next save rewrites the row. An unknown sibling still refuses.
    #[test]
    fn retired_evidence_owed_loads_and_reencodes_without_it() {
        type Row = crate::snapshots::Shared<crate::snapshots::ScanIndexEntry>;
        let current: Row =
            crate::snapshots::tests::manifest_index_entry(Some(&"a".repeat(64))).into();
        let mut row = serde_json::to_value(&current).unwrap();
        row["evidence_owed"] = true.into();
        let old = serde_json::to_vec(&row).unwrap();
        let (loaded, seed) = exact_json::<Row>(Cow::Borrowed(&old)).unwrap();
        assert_eq!(
            serde_json::to_vec(&loaded).unwrap(),
            serde_json::to_vec(&current).unwrap()
        );
        assert_eq!(seed, old);
        row["future_unknown"] = 1.into();
        assert!(exact_json::<Row>(Cow::Borrowed(&serde_json::to_vec(&row).unwrap())).is_err());
    }
    /// [format] An identity row the removed retained-identity arm stored with
    /// `accepted.proved` and `accepted.missing` loads without them and seeds
    /// the stored bytes, so the next save rewrites the row; a row without them
    /// decodes and re-encodes byte-identical. An unknown sibling still refuses.
    #[test]
    fn retired_identity_proof_leaves_load_and_reencode_without_them() {
        type Row = crate::snapshots::ProgressPoint<
            crate::snapshots::claude_request_identity::AcceptedSession,
        >;
        let current = format!(
            r#"{{"progress_generation":7,"accepted":{{"key_epoch":"{}","starts":[1788256800],"shares":[],"incomplete":false}}}}"#,
            "a".repeat(64)
        );
        let (loaded, canonical) = exact_json::<Row>(Cow::Borrowed(current.as_bytes())).unwrap();
        assert_eq!(canonical, current.as_bytes());
        assert_eq!(serde_json::to_vec(&loaded).unwrap(), current.as_bytes());
        let mut row: serde_json::Value = serde_json::from_str(&current).unwrap();
        row["accepted"]["proved"] = format!("v2:{}", "A".repeat(100)).into();
        row["accepted"]["missing"] = serde_json::json!([1_788_256_800_i64]);
        let old = serde_json::to_vec(&row).unwrap();
        let (loaded, seed) = exact_json::<Row>(Cow::Borrowed(&old)).unwrap();
        assert_eq!(serde_json::to_vec(&loaded).unwrap(), current.as_bytes());
        assert_eq!(seed, old);
        assert!(strict_json::<Row>(&old).is_ok());
        row["accepted"]["future_unknown"] = 1.into();
        assert!(exact_json::<Row>(Cow::Borrowed(&serde_json::to_vec(&row).unwrap())).is_err());
    }
    /// [behaviour] Rows an older build wrote with the residue blocked ids the
    /// Codex state-only fallback kept load, re-encode without them (an emptied
    /// residue is omitted), and seed the stored bytes for the next save.
    #[test]
    fn retired_state_only_residue_leaves_load_and_reencode_without_them() {
        use crate::snapshots::{
            ScanResidueWitness as Witness, ScanTraversalCheckpoint as Checkpoint,
        };
        let current = Some(crate::snapshots::tests::traversal_checkpoint());
        let mut row = serde_json::to_value(&current).unwrap();
        row["residue"] = serde_json::json!({"blocked_session_ids": ["session-a"]});
        let old = serde_json::to_vec(&row).unwrap();
        let (loaded, seed) = exact_json::<Option<Checkpoint>>(Cow::Borrowed(&old)).unwrap();
        assert_eq!(
            serde_json::to_vec(&loaded).unwrap(),
            serde_json::to_vec(&current).unwrap()
        );
        assert_eq!(seed, old);
        let witness = Some(Witness {
            census_window_end: "2026-01-01T00:00:00Z".into(),
            ..Default::default()
        });
        let mut row = serde_json::to_value(&witness).unwrap();
        row["codex_state_only_blocked_session_ids"] = serde_json::json!(["session-a"]);
        let old = serde_json::to_vec(&row).unwrap();
        let (loaded, seed) = exact_json::<Option<Witness>>(Cow::Borrowed(&old)).unwrap();
        assert_eq!(loaded, witness);
        assert_eq!(seed, old);
        row["future_unknown"] = 1.into();
        let old = serde_json::to_vec(&row).unwrap();
        assert!(exact_json::<Option<Witness>>(Cow::Borrowed(&old)).is_err());
    }
    /// [format] guard keeps u128 and intentional zero presence.
    #[test]
    fn guard_keeps_u128_and_intentional_zero_presence() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Counts {
            count: u128,
            maybe: Option<u64>,
        }
        for maybe in [None, Some(0), Some(1)] {
            let value = Counts {
                count: u128::MAX,
                maybe,
            };
            let json = json(&value, 1024).unwrap();
            assert_eq!(
                decode::<Counts>(&encode(&json).unwrap(), 1024).unwrap(),
                value
            );
        }
    }
}
