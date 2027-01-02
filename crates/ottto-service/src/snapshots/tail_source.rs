//! Tail state codecs: how one source's PRE-finalization reduction splits into
//! the head and pages of the state database's Tail store (`state_v2::tail`),
//! and back.
//!
//! A head binds the file's route and parse-time meaning, never a delivery
//! input, so an upload-policy, account or sidecar change never voids it.
//! Encoding refuses no record for policy: labels are data, filtered only at
//! upload. Stored state that is missing or inconsistent is a reconstruction
//! cause the caller counts, never a default-empty success.
use super::scan::accumulator::active_clock::ActiveClock;
use super::sources::with_codec;
use super::state_v2::{Collection, CollectionMeta, Shape as PageShape};
use super::*;
use crate::context_footprint::RepositoryIdentity;
use crate::durable_tail_codec::{durable_field, Corrupt, Dec, Durable, Enc, HDigest, Refuse};
use crate::transcript_acquisition::DurableCertificate;

pub(in crate::snapshots) mod claude;
pub(in crate::snapshots) mod codex;
pub(in crate::snapshots) mod counters;
pub(in crate::snapshots) mod load;
pub(in crate::snapshots) mod pi;
pub(in crate::snapshots) mod seam;

pub(in crate::snapshots) fn claude_head_session(
    revision: u32,
    head: &[u8],
) -> Result<Option<String>, ReconstructCause> {
    let mut acc = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    claude::Claude::decode_head(revision, head, &mut acc)?;
    Ok(acc.source_session_id)
}
/// The reduction revision `source`'s codec writes.
pub(in crate::snapshots) fn reduction_revision(source: SnapshotSource) -> u32 {
    with_codec!(source, S => S::REDUCTION_REVISION)
}

/// A retained reduction continues only under the counting rule this read's
/// own evidence selects (off Codex both stay unset), then while its source's
/// parse-time decisions hold. Each refusal carries its check's label.
pub(in crate::snapshots) fn reuse_compatible(
    source: SnapshotSource,
    stored: &SnapshotAccumulator,
    live: &SnapshotAccumulator,
) -> Result<(), ReconstructCause> {
    if !sources::codex::counting::version::reusable(stored, live) {
        return Err(ReconstructCause::Incompatible(
            codex::INCOMPATIBLE_COUNTING_VERSION,
        ));
    }
    with_codec!(source, S => S::decisions_hold(stored))
}

pub(in crate::snapshots) fn retained_heap(
    source: SnapshotSource,
    index: &ScanIndex,
) -> Option<serde_json::Value> {
    with_codec!(source, S => S::retained_heap(index))
}

mod job_template;
pub(in crate::snapshots) use job_template::{
    job_for_carry, job_matches_checkpoint, job_update, seed_full_job_template,
};

/// `source`'s load of `candidate` on `route`, through its codec. `live` is the
/// read's fresh accumulator, configured with this cycle's inputs.
#[allow(
    clippy::too_many_arguments,
    reason = "one codec dispatch carries the cycle's load inputs"
)]
pub(in crate::snapshots) fn load_candidate(
    source: SnapshotSource,
    index: &ScanIndex,
    route: &Path,
    candidate: &CandidateFile,
    live: &SnapshotAccumulator,
    capture: bool,
    held: &mut File,
    scope: &crate::transcript_acquisition::Scope,
) -> (load::Load, u64) {
    with_codec!(
        source,
        S => load::entry::<S>(index, route, candidate, live, capture, held, scope)
    )
}

/// Successfully encoded reduction pages, including unchanged and non-publishing finishes.
/// Temporary encoded pages are dropped collection by collection.
pub(in crate::snapshots) fn resident_bytes(
    source: SnapshotSource,
    acc: &SnapshotAccumulator,
) -> u64 {
    fn size<S: TailSource>(acc: &SnapshotAccumulator) -> u64 {
        S::collections()
            .iter()
            .filter_map(|spec| S::encode_pages(acc, spec.collection).ok())
            .flatten()
            .fold(0u64, |sum, (_, bytes)| {
                sum.saturating_add(bytes.len() as u64)
            })
    }
    with_codec!(source, S => size::<S>(acc))
}

/// `key`'s accepted usage on its committed head, as (requests, tokens), for
/// a codec that stores usage before finish. `None`: no readable head, or a
/// codec whose usage folds only at finish (its totals are unknown, not zero).
pub(in crate::snapshots) fn stored_usage(
    source: SnapshotSource,
    index: &ScanIndex,
    key: &str,
) -> Option<(u64, u64)> {
    with_codec!(source, S => stored_usage_of::<S>(index, key)).map(|acc| {
        let totals = acc.accepted_usage_totals;
        (totals.request_count, totals.total_tokens())
    })
}

fn stored_usage_of<S: TailSource>(index: &ScanIndex, key: &str) -> Option<SnapshotAccumulator> {
    if !S::USAGE_BEFORE_FINISH {
        return None;
    }
    let head = state_v2::load_head(index, key, S::REDUCTION_REVISION).ok()??;
    let mut acc = SnapshotAccumulator::new(S::SOURCE);
    S::decode_head(head.revision, &head.body, &mut acc).ok()?;
    Some(acc)
}

pub(in crate::snapshots) fn stored_codex_legacy_totals(
    index: &ScanIndex,
    key: &str,
) -> Option<UsageTotals> {
    let acc = stored_usage_of::<codex::Codex>(index, key)?;
    (!acc.codex_counting_v2()).then_some(acc.accepted_usage_totals)
}

/// `source`'s pending Tail write for one completion, through its codec.
#[allow(
    clippy::too_many_arguments,
    reason = "one codec dispatch carries the completion's write inputs"
)]
pub(in crate::snapshots) fn pending(
    source: SnapshotSource,
    index: &ScanIndex,
    completed: &sampled_jsonl::CompletedNativeAcquisition,
    active: &sampled_scan::Active,
    candidate: &CandidateFile,
    held: &File,
    capture: bool,
    base: Option<seam::TailBase>,
) -> Option<seam::PendingTail> {
    with_codec!(
        source,
        S => seam::PendingTail::new::<S>(index, completed, active, candidate, held, capture, base)
    )
}

/// `key`'s committed sealed offset on `source`'s Tail route: where its next
/// read continues, read from the head's certificate without decoding the
/// reduction. `None`: no route, no readable head, or a route that cannot be
/// read now; the caller then plans the whole file.
pub(in crate::snapshots) fn committed_sealed_offset(
    source: SnapshotSource,
    index: &ScanIndex,
    key: &str,
) -> Option<u64> {
    let revision = reduction_revision(source);
    state_v2::tail_route_path(index).ok()??;
    let head = state_v2::load_head(index, key, revision).ok()??;
    if head.metadata_only {
        return None;
    }
    let mut d = Dec::new(&head.body);
    HeadIdentity::take(&mut d).ok()?;
    Some(DurableCertificate::take(&mut d).ok()?.sealed_offset)
}

pub(in crate::snapshots) fn certified_certificate(
    body: &[u8],
) -> Result<DurableCertificate, Corrupt> {
    let mut d = Dec::new(body);
    HeadIdentity::take(&mut d)?;
    DurableCertificate::take(&mut d)
}

/// Legacy physical proof keeps the certificate's birth check as well as its
/// object/extent/mtime witness. It never samples the transcript to seed facts.
pub(in crate::snapshots) fn certified_physical_matches(
    body: &[u8],
    metadata: &fs::Metadata,
) -> bool {
    let Ok(certificate) = certified_certificate(body) else {
        return false;
    };
    let Ok(stamp) = crate::transcript_acquisition::FileStamp::capture(metadata.clone()) else {
        return false;
    };
    stamp.same_listing(certificate.inode, certificate.length, certificate.modified)
        && (certificate.birth_nanos == 0
            || metadata.created().ok().and_then(unix_nanos) == Some(certificate.birth_nanos))
}

/// Rebind only a Codex head's route prefix after the caller proves a path
/// carry. Capture, key epoch, certificate, reduction and every page stay exact.
pub(in crate::snapshots) fn carry_codex_head(
    route: &Path,
    old_root: &Path,
    old_path: &Path,
    new_root: &Path,
    new_path: &Path,
    body: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let mut d = Dec::new(body);
    let mut stored =
        HeadIdentity::take(&mut d).map_err(|_| anyhow::anyhow!("tail_carry_identity"))?;
    anyhow::ensure!(
        stored.binding
            == HeadIdentity::new(
                route,
                SnapshotSource::Codex,
                old_root,
                old_path,
                stored.capture
            )
            .binding,
        "tail_carry_identity"
    );
    stored.binding = HeadIdentity::new(
        route,
        SnapshotSource::Codex,
        new_root,
        new_path,
        stored.capture,
    )
    .binding;
    let suffix = d
        .raw(d.remaining())
        .map_err(|_| anyhow::anyhow!("tail_carry_identity"))?;
    let mut out = Enc::count_write(usize::MAX, |e| stored.put(e))
        .map_err(|_| anyhow::anyhow!("tail_carry_identity"))?;
    out.extend_from_slice(suffix);
    Ok(out)
}

/// Why a source's live inputs could not be installed into a loaded head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::snapshots) enum LiveLoadError {
    /// The live input is not available now: the file holds with its debt.
    Unavailable,
    /// The stored state contradicts the live input: a counted reconstruction.
    Reconstruct(ReconstructCause),
}

/// One collection a source stores in pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::snapshots) struct CollectionSpec {
    pub(in crate::snapshots) collection: Collection,
    pub(in crate::snapshots) shape: PageShape,
    /// Elements per page for `Slot` and `Log` (element `i` on page `i / g`);
    /// 0 for `Hour`, one page per hour.
    pub(in crate::snapshots) g: u32,
    /// Staged with its table entry even when empty, so a load can tell an
    /// empty collection from a missing one.
    pub(in crate::snapshots) required: bool,
    /// The collection can hold private strings. Replacing one or removing
    /// a committed page stages `Change::DropsPrivate` to purge the old value.
    pub(in crate::snapshots) private: bool,
}

/// Why stored state cannot be reused. Each is a counted reconstruction,
/// never a hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::snapshots) enum ReconstructCause {
    /// Bytes that do not decode, or decoded facts that contradict each other.
    Corrupt,
    /// A capture mode, page geometry or revision this build does not read
    /// this way, or live evidence the stored state cannot continue under.
    /// Carries its counter label: `incompatible` for the shared checks
    /// (`INCOMPATIBLE`), or the name of the source's own failed check.
    Incompatible(&'static str),
    /// A required collection, or some of its elements, is missing.
    Incomplete,
    /// The head was written for another route, scan root or path.
    Identity,
    /// The head's keyed fields were made under another attribution key: an
    /// explicit action (a key rotation), not a failure. Attribution toggled
    /// on or off is no rotation (`HeadIdentity::check`).
    KeyEpoch,
}
impl ReconstructCause {
    /// The shared checks' incompatibility, counted as `incompatible`.
    pub(in crate::snapshots) const INCOMPATIBLE: Self = Self::Incompatible("incompatible");

    pub(in crate::snapshots) fn label(self) -> &'static str {
        match self {
            Self::Corrupt => "corrupt",
            Self::Incompatible(label) => label,
            Self::Incomplete => "incomplete",
            Self::Identity => "identity",
            Self::KeyEpoch => "key_epoch",
        }
    }
}
impl From<Corrupt> for ReconstructCause {
    fn from(_: Corrupt) -> Self {
        Self::Corrupt
    }
}

/// What a head binds: the route and file it was reduced for, the
/// parse-time capture mode, and the epoch of the key its keyed fields were
/// made under. The route is the destination-scoped index path, so it names
/// the upload destination namespace. The reduction revision is the head's
/// stored revision. Upload context, replay generation, the artifacts flag,
/// the sidecar digest, the account witness and version strings are not
/// inputs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::snapshots) struct HeadIdentity {
    binding: [u8; 32],
    capture: bool,
    /// The source's `TailSource::key_epoch` when the head was made.
    key_epoch: Option<[u8; 32]>,
}
impl HeadIdentity {
    pub(in crate::snapshots) fn new(
        index_path: &Path,
        source: SnapshotSource,
        scan_root: &Path,
        path: &Path,
        request_identity_capture: bool,
    ) -> Self {
        let (index_path, scan_root, path) = (
            local_index_key(index_path),
            local_index_key(scan_root),
            local_index_key(path),
        );
        let mut hash = Sha256::new();
        for part in [
            "ottto-tail-head-identity:v1",
            &index_path,
            source.api_slug(),
            &scan_root,
            &path,
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        Self {
            binding: hash.finalize().into(),
            capture: request_identity_capture,
            key_epoch: with_codec!(source, S => S::key_epoch()),
        }
    }
    fn put(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        self.binding.put_h(e, "HeadIdentity.binding")?;
        self.capture.put(e)?;
        // No key is all zeros: an HMAC output never is.
        self.key_epoch
            .unwrap_or_default()
            .put_h(e, "HeadIdentity.key_epoch")
    }
    fn take(d: &mut Dec<'_>) -> Result<Self, Corrupt> {
        let binding = <[u8; 32]>::take_h(d)?;
        let capture = bool::take(d)?;
        let key_epoch = <[u8; 32]>::take_h(d)?;
        Ok(Self {
            binding,
            capture,
            key_epoch: (key_epoch != [0; 32]).then_some(key_epoch),
        })
    }
    /// Decodes only the head's leading identity, before any page or private
    /// field: another route is `Identity`, another capture mode
    /// `Incompatible`, another key `KeyEpoch`. `Ok(true)`: a key on one side
    /// only, so session attribution was toggled since. That is a settings
    /// change, applied forward only: the head is reused with its
    /// keyed fields scrubbed, as a retained parse's are, never re-read.
    pub(in crate::snapshots) fn check(&self, head: &[u8]) -> Result<bool, ReconstructCause> {
        let stored = Self::take(&mut Dec::new(head))?;
        if stored.binding != self.binding {
            return Err(ReconstructCause::Identity);
        }
        if stored.capture != self.capture {
            return Err(ReconstructCause::INCOMPATIBLE);
        }
        match (stored.key_epoch, self.key_epoch) {
            (Some(stored), Some(current)) if stored != current => Err(ReconstructCause::KeyEpoch),
            (stored, current) => Ok(stored != current),
        }
    }
}

/// A decoded head's parts outside the accumulator.
pub(in crate::snapshots) struct DecodedHead {
    pub(in crate::snapshots) certificate: DurableCertificate,
    pub(in crate::snapshots) report: JsonlReadReport,
    pub(in crate::snapshots) scalars: (usize, usize, bool),
}

// The checkpoint as the head stores it: samples as offset and SHA-256 only.
crate::durable_tail_codec::durable_struct!(DurableCertificate {
    N device: u64,
    N inode: u64,
    N length: u64,
    N modified: (i64, i64),
    N birth_nanos: u64,
    N sealed_offset: u64,
    N sample_len: u32,
    H head_sha256: [u8; 32],
    H boundary_sha256: [u8; 32],
    N verified_unix_seconds: u64,
    N audit_debt_unix_seconds: Option<u64>,
});

/// One source's Tail codec. Generic code iterates `collections()`, never a
/// fixed list.
pub(in crate::snapshots) trait TailSource: NativeLines {
    const SOURCE: SnapshotSource;
    /// Bumped only when the meaning of the parse-time reduction changes: the
    /// source's line rules carry the literal.
    const REDUCTION_REVISION: u32 = <Self as NativeLines>::REVISION;
    /// The oldest revision `decode_head` still reads; a codec that accepts an
    /// older one decodes its layout explicitly.
    const OLDEST_DECODED_REVISION: u32 = Self::REDUCTION_REVISION;
    /// The head stores the accepted usage totals: usage is accepted while the
    /// file is read, not folded at finish.
    const USAGE_BEFORE_FINISH: bool = false;
    fn retained_heap(_index: &ScanIndex) -> Option<serde_json::Value> {
        None
    }
    fn collections() -> &'static [CollectionSpec];
    /// How many elements of `collection` the accumulator holds.
    fn elements(acc: &SnapshotAccumulator, collection: Collection) -> u64;
    /// A finish-only or live field that must still be empty at the seam: the
    /// stage refuses it as an `E` field, setting that file aside alone.
    fn finish_field_nonempty(acc: &SnapshotAccumulator) -> Option<&'static str>;
    fn encode_head(
        view: &PreFinalization<'_>,
        certificate: &DurableCertificate,
        id: &HeadIdentity,
    ) -> Result<Vec<u8>, Refuse>;
    /// A `Log` collection's elements, in its full encode's (sorted) order.
    /// The defaults are the shared changed-file log; a codec with another
    /// `Log` overrides them for it.
    fn log_keys(acc: &SnapshotAccumulator, _collection: Collection) -> Vec<&String> {
        changed_files::keys(acc)
    }
    /// One `Log` page holding `keys`, in this order.
    fn log_page(_collection: Collection, keys: &[&String]) -> Result<Vec<u8>, Refuse> {
        changed_files::page(keys)
    }
    /// A stored `Log` page's elements, in stored order.
    fn log_page_keys(
        _collection: Collection,
        bytes: &[u8],
    ) -> Result<Vec<String>, ReconstructCause> {
        changed_files::page_keys(bytes)
    }
    /// Every page of `collection`, by position.
    fn encode_pages(
        acc: &SnapshotAccumulator,
        collection: Collection,
    ) -> Result<Vec<(u64, Vec<u8>)>, Refuse>;
    /// Replaces `into` with the head's fields; decode pages after it.
    fn decode_head(
        revision: u32,
        head: &[u8],
        into: &mut SnapshotAccumulator,
    ) -> Result<DecodedHead, ReconstructCause>;
    /// One page, in ascending page order per collection.
    fn decode_page(
        collection: Collection,
        page: u64,
        bytes: &[u8],
        into: &mut SnapshotAccumulator,
    ) -> Result<(), ReconstructCause>;
    /// Facts the decoded state must satisfy beyond its counts; none by
    /// default.
    fn facts(_acc: &SnapshotAccumulator) -> Result<(), ReconstructCause> {
        Ok(())
    }
    /// The parse-time decisions the stored state was reduced under still
    /// hold; none by default.
    fn decisions_hold(_stored: &SnapshotAccumulator) -> Result<(), ReconstructCause> {
        Ok(())
    }
    /// The epoch of the key every keyed field this codec stores is made
    /// under; `None` without a key. A head from another key is never reused.
    fn key_epoch() -> Option<[u8; 32]> {
        None
    }
    /// Installs the live inputs of this read into a validated stored state,
    /// before the load publishes it as reused. `live` is the read's fresh
    /// accumulator, configured before any line (sidecar projection,
    /// counting rule); a load never parses with it.
    /// By default a source's live inputs join at finish, never into the
    /// stored state.
    fn install_live(
        _stored: &mut SnapshotAccumulator,
        _fresh: &CandidateFile,
        _live: &SnapshotAccumulator,
    ) -> Result<(), LiveLoadError> {
        Ok(())
    }

    /// After every page: each declared collection's stored geometry and
    /// element count against the decoded state, then the source's facts.
    fn validate_loaded(
        acc: &mut SnapshotAccumulator,
        stored: &BTreeMap<Collection, CollectionMeta>,
    ) -> Result<(), ReconstructCause> {
        if stored.keys().any(|collection| {
            !Self::collections()
                .iter()
                .any(|spec| spec.collection == *collection)
        }) {
            return Err(ReconstructCause::Corrupt);
        }
        for spec in Self::collections() {
            let Some(meta) = stored.get(&spec.collection) else {
                if spec.required {
                    return Err(ReconstructCause::Incomplete);
                }
                continue;
            };
            if meta.shape != spec.shape || meta.elements_per_page != spec.g {
                return Err(ReconstructCause::INCOMPATIBLE);
            }
            if meta.elements != Self::elements(acc, spec.collection) {
                return Err(ReconstructCause::Incomplete);
            }
        }
        // Count the stored page before discarding an impossible duration.
        // A bad clock alone must never force a transcript reconstruction.
        acc.codex_active = acc.codex_active.filter(ActiveClock::valid);
        Self::facts(acc)
    }
}

/// The head envelope every codec writes: the identity, the checkpoint
/// certificate, the read report and the three reduction scalars, then the
/// codec's `lead`, the shared head-field walk and the codec's `trailer`.
/// Opening-call file paths are content: the opening-settings fact stores them
/// by call id, so no head holds them.
fn encode_envelope(
    view: &PreFinalization<'_>,
    certificate: &DurableCertificate,
    id: &HeadIdentity,
    lead: impl Fn(&mut Enc<'_>) -> Result<(), Refuse>,
    trailer: impl Fn(&mut Enc<'_>) -> Result<(), Refuse>,
) -> Result<Vec<u8>, Refuse> {
    let scalars = (
        view.recognized_usage_drop_count,
        view.positive_recognized_usage_count,
        view.positive_usage_evidence,
    );
    Enc::count_write(usize::MAX, |e| {
        e.with_moved_field("OpeningCall.files", |e| {
            id.put(e)?;
            certificate.put(e)?;
            view.report.put(e)?;
            scalars.put(e)?;
            lead(e)?;
            put_fields(view.accumulator, e)?;
            trailer(e)
        })
    })
}

/// `S`'s envelope back, at a revision its codec decodes: the accumulator, the
/// codec's `lead` and `trailer`, and the parts outside the accumulator.
fn decode_envelope<S: TailSource, L, T>(
    revision: u32,
    head: &[u8],
    lead: impl FnOnce(&mut Dec<'_>) -> Result<L, Corrupt>,
    trailer: impl FnOnce(&mut Dec<'_>) -> Result<T, Corrupt>,
) -> Result<(SnapshotAccumulator, L, T, DecodedHead), ReconstructCause> {
    if !(S::OLDEST_DECODED_REVISION..=S::REDUCTION_REVISION).contains(&revision) {
        return Err(ReconstructCause::INCOMPATIBLE);
    }
    let mut d = Dec::new(head);
    HeadIdentity::take(&mut d)?;
    let certificate = DurableCertificate::take(&mut d)?;
    let report = JsonlReadReport::take(&mut d)?;
    let scalars = <(usize, usize, bool)>::take(&mut d)?;
    let lead = lead(&mut d)?;
    let mut acc = take_fields(&mut d)?;
    // Heads from before the one limit kept 9 started and 33 opened skills and
    // did not note that more were left out.
    acc.skill_detector_incomplete |=
        acc.provider_skills.len() == 9 || acc.activity_skills.len() == 33;
    let trailer = trailer(&mut d)?;
    d.finish()?;
    let head = DecodedHead {
        certificate,
        report,
        scalars,
    };
    Ok((acc, lead, trailer, head))
}

/// `Slot` and `Log` pages: element `i` on page `i / g`, each page a count and
/// its elements.
fn fixed_pages<T>(
    items: &[T],
    g: u32,
    put: impl Fn(&T, &mut Enc<'_>) -> Result<(), Refuse>,
) -> Result<Vec<(u64, Vec<u8>)>, Refuse> {
    items
        .chunks(g as usize)
        .enumerate()
        .map(|(page, chunk)| Ok((page as u64, page_bytes(chunk.iter(), &put)?)))
        .collect()
}

/// One page: a count, then each element.
fn page_bytes<'a, T: 'a>(
    items: impl ExactSizeIterator<Item = &'a T> + Clone,
    put: impl Fn(&T, &mut Enc<'_>) -> Result<(), Refuse>,
) -> Result<Vec<u8>, Refuse> {
    Enc::count_write(usize::MAX, |e| {
        e.varint(items.len() as u64)?;
        items.clone().try_for_each(|item| put(item, e))
    })
}

/// One page's elements, each through `take`. An empty page, a count above
/// `g` (when set) or trailing bytes are corrupt.
fn read_page(
    bytes: &[u8],
    g: u32,
    mut take: impl FnMut(&mut Dec<'_>) -> Result<(), ReconstructCause>,
) -> Result<(), ReconstructCause> {
    let mut d = Dec::new(bytes);
    let count = d.varint()?;
    if count == 0 || (g > 0 && count > u64::from(g)) {
        return Err(ReconstructCause::Corrupt);
    }
    for _ in 0..count {
        take(&mut d)?;
    }
    Ok(d.finish()?)
}

/// A `Slot` page must start where the previous pages ended.
fn slot_start(page: u64, g: u32, held: usize) -> Result<(), ReconstructCause> {
    if page.checked_mul(u64::from(g)) == Some(held as u64) {
        Ok(())
    } else {
        Err(ReconstructCause::Corrupt)
    }
}

/// One `Slot` page of plain elements onto `into`, in stored order.
fn read_slot_vec<T: Durable + crate::heap_layout_bound::HeapLayoutBound>(
    page: u64,
    bytes: &[u8],
    g: u32,
    into: &mut crate::owned_heap::OwnedVec<T>,
) -> Result<(), ReconstructCause> {
    slot_start(page, g, into.len())?;
    read_page(bytes, g, |d| {
        into.push(T::take(d)?);
        Ok(())
    })
}

/// An hourly bucket's page: its hour since the epoch. A start that does not
/// parse (the parser never writes one) shares the last page.
fn hour_page(bucket_start: &str) -> u64 {
    OffsetDateTime::parse(bucket_start, &Rfc3339).map_or(u64::MAX, |start| {
        start.unix_timestamp().div_euclid(3600) as u64
    })
}

/// `Hour` pages of `map`, the one hourly page codec (capability buckets, and
/// `UsageHours` for the sources that store usage buckets): each entry on its
/// bucket start's hour page in map order, a page a count then each key and
/// value.
fn hour_pages<K: Durable, V: Durable>(
    map: &BTreeMap<K, V>,
    start: impl Fn(&K) -> &str,
) -> Result<Vec<(u64, Vec<u8>)>, Refuse> {
    let mut hours: BTreeMap<u64, Vec<(&K, &V)>> = BTreeMap::new();
    for (key, value) in map {
        hours
            .entry(hour_page(start(key)))
            .or_default()
            .push((key, value));
    }
    hours
        .into_iter()
        .map(|(hour, entries)| {
            let bytes = page_bytes(entries.iter(), |(key, value), e| {
                key.put(e)?;
                value.put(e)
            })?;
            Ok((hour, bytes))
        })
        .collect()
}

/// The hashed changed-file log shared by every source's codec. `G` is page
/// geometry: additional keys create additional pages, never a total-data cap.
mod changed_files {
    use super::*;
    pub(super) const G: u32 = 256;
    pub(super) fn keys(acc: &SnapshotAccumulator) -> Vec<&String> {
        acc.activity_changed_file_hashes.iter().collect()
    }
    pub(super) fn page(keys: &[&String]) -> Result<Vec<u8>, Refuse> {
        page_bytes(keys.iter(), |hash, e| {
            hash.put_h(e, "SnapshotAccumulator.activity_changed_file_hashes")
        })
    }
    pub(super) fn page_keys(bytes: &[u8]) -> Result<Vec<String>, ReconstructCause> {
        let mut keys = Vec::new();
        read_page(bytes, G, |d| {
            keys.push(String::take_h(d)?);
            Ok(())
        })?;
        Ok(keys)
    }
    pub(super) fn decode(
        bytes: &[u8],
        into: &mut SnapshotAccumulator,
    ) -> Result<(), ReconstructCause> {
        read_page(bytes, G, |d| {
            if into.activity_changed_file_hashes.insert(String::take_h(d)?) {
                Ok(())
            } else {
                Err(ReconstructCause::Corrupt)
            }
        })
    }
}

/// Every page of `S`'s `Log` `collection` from its first: its keys in order,
/// `g` per page.
fn full_log_pages<S: TailSource>(
    acc: &SnapshotAccumulator,
    collection: Collection,
    g: u32,
) -> Result<Vec<(u64, Vec<u8>)>, Refuse> {
    S::log_keys(acc, collection)
        .chunks(g as usize)
        .enumerate()
        .map(|(page, keys)| Ok((page as u64, S::log_page(collection, keys)?)))
        .collect()
}

/// A capability bucket's start: the first part of its key.
fn capability_hour(key: &(String, String, String)) -> &str {
    &key.0
}

/// One stored `Hour` page into `map`. An entry off its own hour's page, or a
/// key stored twice, is corrupt.
fn read_hour_page<K: Durable + Ord, V: Durable>(
    page: u64,
    bytes: &[u8],
    map: &mut BTreeMap<K, V>,
    start: impl Fn(&K) -> &str,
) -> Result<(), ReconstructCause> {
    read_page(bytes, 0, |d| {
        let key = K::take(d)?;
        let value = V::take(d)?;
        if hour_page(start(&key)) != page || map.insert(key, value).is_some() {
            return Err(ReconstructCause::Corrupt);
        }
        Ok(())
    })
}

/// A required collection without private strings, of `shape`.
const fn spec(collection: Collection, shape: PageShape, g: u32) -> CollectionSpec {
    CollectionSpec {
        collection,
        shape,
        g,
        required: true,
        private: false,
    }
}
const fn slot(collection: Collection, g: u32) -> CollectionSpec {
    spec(collection, PageShape::Slot, g)
}
const fn hour(collection: Collection) -> CollectionSpec {
    spec(collection, PageShape::Hour, 0)
}
const fn log(collection: Collection, g: u32) -> CollectionSpec {
    spec(collection, PageShape::Log, g)
}

/// The hashed changed-file log.
const CHANGED_FILES: CollectionSpec = log(Collection::ChangedFiles, changed_files::G);

/// The session facts collection every codec stores: content the head never
/// carries, one fact per page at its kind's position.
const SESSION_FACTS: CollectionSpec = CollectionSpec {
    collection: Collection::SessionFacts,
    shape: PageShape::Slot,
    g: 1,
    required: true,
    private: true,
};

/// The collections several codecs store, one arm each: the changed files,
/// the capability hours and the session facts. A codec's `elements`,
/// `encode_pages` and `decode_page` match their own collections and fall
/// through to these.
fn shared_elements(acc: &SnapshotAccumulator, collection: Collection) -> usize {
    match collection {
        Collection::ChangedFiles => acc.activity_changed_file_hashes.len(),
        Collection::CapabilityHours => acc.activity_capability_buckets.len(),
        Collection::SessionFacts => fact_count(acc),
        _ => 0,
    }
}
fn shared_pages<S: TailSource>(
    acc: &SnapshotAccumulator,
    collection: Collection,
) -> Result<Vec<(u64, Vec<u8>)>, Refuse> {
    match collection {
        Collection::ChangedFiles => full_log_pages::<S>(acc, collection, changed_files::G),
        Collection::CapabilityHours => {
            hour_pages(&acc.activity_capability_buckets, capability_hour)
        }
        Collection::SessionFacts => fact_pages(acc),
        _ => Ok(Vec::new()),
    }
}
fn read_shared_page(
    collection: Collection,
    page: u64,
    bytes: &[u8],
    into: &mut SnapshotAccumulator,
) -> Result<(), ReconstructCause> {
    match collection {
        Collection::ChangedFiles => changed_files::decode(bytes, into),
        Collection::CapabilityHours => read_hour_page(
            page,
            bytes,
            &mut into.activity_capability_buckets,
            capability_hour,
        ),
        Collection::SessionFacts => read_fact_page(page, bytes, into),
        _ => Err(ReconstructCause::Corrupt),
    }
}

/// The session facts: content the head never carries, one element
/// per page at the kind's position, `[kind][version][value]`. A slot is
/// rewritten when its fact changes. An unknown kind or version holds its file
/// as future state. Workspace accepts path-only v1 and v2 with a Git or non-Git
/// binding independently of the other v1 facts, and opening settings accepts
/// v1, v2, which appends the request-1 MCP schema count, and v3, which then
/// appends request 1's image and document count (written only above 0, for a
/// measured request 1). The Codex prelude accepts v1 and v2, which is v1
/// followed by one length-prefixed extension a later build writes for a
/// start it counted: this build keeps a sealed
/// start's extension and writes it back unchanged as v2, and writes v1
/// otherwise. The MCP servers roster accepts v1, v2 with deferred tokens,
/// v3 with full-tool tokens bound to a sealed Codex opening, and v4 with
/// pending counts bound to an open Codex start. Claude notices append
/// per-row state and counts to v1 in v5.
/// The head reduction revision stays unchanged. Kinds are shared by every codec; a kind
/// its source never sets is never stored (the Codex agent label and prelude on
/// Claude).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fact {
    Title = 0,
    FirstPrompt = 1,
    Workspace = 2,
    OpeningSettings = 3,
    /// Codex: the agent label (nickname or role) a subagent rollout carries.
    AgentLabel = 4,
    /// Codex: the session-start prelude parser, with its loaded texts.
    CodexPrelude = 5,
    McpServers = 6,
    /// Presence is the evidence. An old head has no such page.
    EntrypointInherited = 7,
    SkillUse = 8,
    CodexActive = 9,
}

impl SnapshotSource {
    fn session_facts(self) -> &'static [Fact] {
        use Fact::{
            AgentLabel, CodexActive, CodexPrelude, EntrypointInherited, FirstPrompt, McpServers,
            OpeningSettings, SkillUse, Title, Workspace,
        };
        match self {
            Self::ClaudeCode => &[
                Title,
                FirstPrompt,
                Workspace,
                OpeningSettings,
                AgentLabel,
                CodexPrelude,
                McpServers,
                EntrypointInherited,
                SkillUse,
            ],
            Self::Codex => &[
                Title,
                FirstPrompt,
                Workspace,
                OpeningSettings,
                AgentLabel,
                CodexPrelude,
                McpServers,
                SkillUse,
                CodexActive,
            ],
            Self::Pi => &[
                Title,
                FirstPrompt,
                Workspace,
                OpeningSettings,
                AgentLabel,
                CodexPrelude,
                McpServers,
                SkillUse,
            ],
        }
    }
}

const FACT_VERSION: u64 = 1;
const WORKSPACE_BINDING_VERSION: u64 = 2;
const OPENING_MCP_SCHEMAS_VERSION: u64 = 2;
const OPENING_MEDIA_BLOCKS_VERSION: u64 = 3;
/// A Codex prelude fact with an extension after the v1 fields: a sealed
/// start a later build counted. This build writes it back only as it read it,
/// so that build can roll back to this one with nothing held, re-read or
/// changed in what the start sends.
const CODEX_PRELUDE_EXTENSION_VERSION: u64 = 2;

crate::durable_tail_codec::durable_struct!(RepositoryIdentity {
    U repository_hash: Option<String>,
    U repository_identity_source: Option<String>,
    U workspace_kind: Option<String>,
    U repository_label: Option<String>,
    U repository_label_source: Option<String>,
});

impl Fact {
    fn present(self, acc: &SnapshotAccumulator) -> bool {
        match self {
            Self::Title => acc.title.is_some(),
            Self::FirstPrompt => {
                acc.first_prompt_material.is_some() || acc.first_prompt_title.is_some()
            }
            Self::Workspace => acc.workspace_path.is_some(),
            Self::OpeningSettings => acc.session_start.has_opening_fact(),
            Self::AgentLabel => acc.codex_agent_label.is_some(),
            Self::CodexPrelude => acc.session_start.has_codex_prelude(),
            Self::McpServers => acc.session_start.has_mcp_roster(),
            Self::SkillUse => !acc.skill_use.is_empty(),
            Self::CodexActive => acc.codex_active.is_some(),
            Self::EntrypointInherited => acc.origin.entrypoint_inherited == Some(true),
        }
    }

    fn put(self, acc: &SnapshotAccumulator, e: &mut Enc<'_>) -> Result<(), Refuse> {
        e.varint(self as u64)?;
        let version = match self {
            Self::Workspace if acc.repository_binding.is_some() => WORKSPACE_BINDING_VERSION,
            Self::OpeningSettings if acc.session_start.has_start_media_blocks() => {
                OPENING_MEDIA_BLOCKS_VERSION
            }
            Self::OpeningSettings if acc.session_start.has_mcp_schemas() => {
                OPENING_MCP_SCHEMAS_VERSION
            }
            Self::CodexPrelude if acc.session_start.has_sealed_codex_start() => {
                CODEX_PRELUDE_EXTENSION_VERSION
            }
            _ => FACT_VERSION,
        };
        if self != Self::McpServers {
            e.varint(version)?;
        }
        match self {
            Self::SkillUse => acc.skill_use.put(e),
            Self::CodexActive => acc.codex_active.expect("present clock").put(e),
            Self::EntrypointInherited => Ok(()),
            Self::Title => acc.title.put(e),
            Self::FirstPrompt => {
                acc.first_prompt_material.put(e)?;
                acc.first_prompt_title.put(e)
            }
            // A path never enters a record body (`PathBuf` refuses outside
            // hashing); the workspace path is a parsed JSON string, stored so.
            Self::Workspace => {
                acc.workspace_path
                    .as_ref()
                    .map(|path| {
                        path.to_str()
                            .map(str::to_owned)
                            .ok_or(Refuse::NonEmpty("SnapshotAccumulator.workspace_path"))
                    })
                    .transpose()?
                    .put(e)?;
                if let Some(binding) = &acc.repository_binding {
                    binding.put(e)?;
                }
                Ok(())
            }
            Self::OpeningSettings => acc.session_start.put_opening_fact(e),
            Self::AgentLabel => acc.codex_agent_label.put(e),
            Self::McpServers => {
                let fact = acc.session_start.mcp_roster_fact();
                e.varint(fact.version())?;
                acc.session_start.put_mcp_roster(e, fact)
            }
            Self::CodexPrelude => {
                acc.session_start.put_codex_prelude_fact(e)?;
                acc.session_start.put_sealed_codex_start(e)
            }
        }
    }

    fn tag(
        source: SnapshotSource,
        page: u64,
        d: &mut Dec<'_>,
    ) -> Result<(Self, u64), ReconstructCause> {
        let fact = source
            .session_facts()
            .iter()
            .copied()
            .find(|fact| *fact as u64 == page)
            .ok_or(ReconstructCause::INCOMPATIBLE)?;
        if d.varint()? != page {
            return Err(ReconstructCause::Corrupt);
        }
        let version = d.varint()?;
        if version != FACT_VERSION
            && !(fact == Self::Workspace && version == WORKSPACE_BINDING_VERSION)
            && !(fact == Self::OpeningSettings
                && matches!(
                    version,
                    OPENING_MCP_SCHEMAS_VERSION | OPENING_MEDIA_BLOCKS_VERSION
                ))
            && !(fact == Self::CodexPrelude && version == CODEX_PRELUDE_EXTENSION_VERSION)
            && !(fact == Self::McpServers
                && matches!(
                    version,
                    super::session_start::MCP_SERVER_TOKENS_VERSION
                        | super::session_start::MCP_SERVER_FULL_TOKENS_VERSION
                        | super::session_start::MCP_SERVER_OPEN_TOKENS_VERSION
                        | super::session_start::MCP_SERVER_NOTICES_VERSION
                ))
        {
            return Err(ReconstructCause::INCOMPATIBLE);
        }
        Ok((fact, version))
    }

    /// One fact page into a decoded head's state.
    fn take(
        page: u64,
        bytes: &[u8],
        into: &mut SnapshotAccumulator,
    ) -> Result<(), ReconstructCause> {
        let mut d = Dec::new(bytes);
        let (fact, version) = Self::tag(into.source, page, &mut d)?;
        match fact {
            Self::CodexActive => {
                // Only the display payload is optional. The tag, version and
                // the store's page membership must still match.
                let clock = ActiveClock::take(&mut d)
                    .ok()
                    .filter(|_| d.finish().is_ok());
                into.codex_active = Some(clock.unwrap_or(ActiveClock::DAMAGED));
                return Ok(());
            }
            Self::SkillUse => {
                if d.remaining() > scan::skill_use::MAX_PAGE {
                    return Err(ReconstructCause::Corrupt);
                }
                into.skill_use = scan::skill_use::SkillUse::take(&mut d)?;
                if !into.skill_use.valid() {
                    return Err(ReconstructCause::Corrupt);
                }
            }
            Self::EntrypointInherited => {
                if into.origin.entrypoint.is_none() {
                    return Err(ReconstructCause::Corrupt);
                }
                into.origin.entrypoint_inherited = Some(true);
            }
            Self::Title => into.title = <Option<String> as Durable>::take(&mut d)?,
            Self::FirstPrompt => {
                into.first_prompt_material = <Option<String> as Durable>::take(&mut d)?;
                into.first_prompt_title = <Option<String> as Durable>::take(&mut d)?;
            }
            Self::Workspace => {
                into.workspace_path = <Option<String> as Durable>::take(&mut d)?.map(PathBuf::from);
                into.repository_binding = if version == WORKSPACE_BINDING_VERSION {
                    Some(RepositoryIdentity::take(&mut d)?)
                } else {
                    None
                };
            }
            Self::OpeningSettings => {
                let mcp_schemas = version != FACT_VERSION;
                into.session_start.take_opening_fact(&mut d, mcp_schemas)?;
                if version == OPENING_MEDIA_BLOCKS_VERSION {
                    into.session_start.take_start_media_blocks(&mut d)?;
                }
            }
            Self::AgentLabel => into.codex_agent_label = <Option<String> as Durable>::take(&mut d)?,
            Self::McpServers => into.session_start.take_mcp_roster(&mut d, version)?,
            Self::CodexPrelude => {
                into.session_start.take_codex_prelude_fact(&mut d)?;
                if version == CODEX_PRELUDE_EXTENSION_VERSION {
                    let extension = d.len_prefixed()?;
                    into.session_start.take_codex_prelude_extension(extension)?;
                }
            }
        }
        d.finish()?;
        // A stored slot holds its fact: an empty one is corrupt.
        if fact.present(into) {
            Ok(())
        } else {
            Err(ReconstructCause::Corrupt)
        }
    }
}

/// How many session facts `acc` holds.
fn fact_count(acc: &SnapshotAccumulator) -> usize {
    acc.source
        .session_facts()
        .iter()
        .filter(|fact| fact.present(acc))
        .count()
}

/// The session-fact pages of `acc`, each at its kind's position.
fn fact_pages(acc: &SnapshotAccumulator) -> Result<Vec<(u64, Vec<u8>)>, Refuse> {
    acc.source
        .session_facts()
        .iter()
        .copied()
        .filter(|fact| fact.present(acc))
        .map(|fact| {
            if fact == Fact::CodexPrelude {
                crate::local_resource_diagnostics::codex_start_fact(
                    acc.session_start.has_sealed_codex_start(),
                );
            }
            Ok((
                fact as u64,
                Enc::count_write(usize::MAX, |e| fact.put(acc, e))?,
            ))
        })
        .collect()
}

/// One stored session-fact page into a decoded head's state.
fn read_fact_page(
    page: u64,
    bytes: &[u8],
    into: &mut SnapshotAccumulator,
) -> Result<(), ReconstructCause> {
    Fact::take(page, bytes, into)
}

// Artifacts are head data: collected whatever the upload toggle says, and
// filtered only when an item is built.
crate::durable_tail_codec::durable_struct!(SessionArtifact {
    U kind: String,
    U value: String,
});

macro_rules! head_fields {
    ($({ $($c:ident $f:ident : $ty:ty,)* }
        retired { $($rc:ident $rf:ident : $rty:ty = $empty:expr_2021 => $old:ident : $shape:ty,)* })*
        last { $($last_c:ident $last_f:ident : $last_ty:ty,)* }) => {
        fn put_fields(acc: &SnapshotAccumulator, e: &mut Enc<'_>) -> Result<(), Refuse> {
            let SnapshotAccumulator { $($($f,)*)* $($last_f,)* } = acc;
            $(
                $(durable_field!(put $c, e, $f, $ty, concat!("SnapshotAccumulator.", stringify!($f)));)*
                $(let value: &$rty = &$empty;
                durable_field!(put $rc, e, value, $rty, concat!("SnapshotAccumulator.", stringify!($old)));)*
            )*
            $(durable_field!(put $last_c, e, $last_f, $last_ty, concat!("SnapshotAccumulator.", stringify!($last_f)));)*
            Ok(())
        }
        fn take_fields(d: &mut Dec<'_>) -> Result<SnapshotAccumulator, Corrupt> {
            $(
                $(let $f = durable_field!(take $c, d, $ty);)*
                $(let _ = durable_field!(take $rc, d, $rty);)*
            )*
            $(let $last_f = durable_field!(take $last_c, d, $last_ty);)*
            Ok(SnapshotAccumulator { $($($f,)*)* $($last_f,)* })
        }
        #[cfg(test)]
        fn shape_fields(s: &mut crate::durable_tail_codec::Shape) {
            $(
                $(durable_field!(shape $c, s, $f, $ty);)*
                $(durable_field!(shape $rc, s, $old, $shape);)*
            )*
            $(durable_field!(shape $last_c, s, $last_f, $last_ty);)*
        }
    };
}
// The head-field core every codec writes: each accumulator field by its Tail
// home. Stored fields keep their record class, except that skill labels are
// plain data and the fork parent and artifacts are stored. `X` fields are
// content every codec keeps as session facts (`tail.page.session_facts`); the
// Codex agent label is Codex's fact, and a Claude head refuses it. `I` marks a
// field this walk does not store: a codec keeps its own `I` fields in its
// pages or in a trailer after this walk, or never stores them (finish-only
// and live fields, listed in its `finish_field_nonempty`). Claude's: pages
// (responses, tool uses, changed files, capability buckets, compactions),
// finish-only fields (usage ids and occurrences, money, cache observations
// and requests, usage buckets and totals), live fields (Desktop identity,
// spawn lineage, scheduled-task marker and id, account hash). The Pi ledger and Codex's `I` fields are
// written only by those sources' parsers (Codex's by
// `apply_codex_owned_line`), so a Claude parse leaves them empty.
// Retired entries retain only the original byte walk and shape descriptors.
head_fields! {
    {
        N source: SnapshotSource,
        H cache_configuration_witness: Option<String>,
        N cache_task_complete_at: Option<String>,
        N cache_pending_idle: Option<u64>,
        I cache_active_turns: BTreeSet<String>,
        N context_curve_enabled: bool,
        U source_session_id: Option<String>,
        I account_identifier_hash: Option<String>,
        X title: Option<String>,
        N title_source: Option<String>,
        X first_prompt_title: Option<String>,
        X first_prompt_material: Option<String>,
        I job_template: Option<crate::session_attribution::job_template::JobState>,
        I job_template_changed: bool,
        I job_material: Option<String>,
        N provider_skills: BTreeSet<String>,
        N started_at: Option<String>,
        N ended_at: Option<String>,
        N last_activity_at: Option<String>,
        U workspace_hash: Option<String>,
        X workspace_path: Option<PathBuf>,
        // No head bytes: the optional binding belongs only to Workspace v2.
        I repository_binding: Option<crate::context_footprint::RepositoryIdentity>,
        U latest_model: Option<String>,
        U latest_reasoning_effort: Option<String>,
        L latest_turn_id: Option<String>,
    }
    retired {
        I retired_codex_turn_traces: serde::de::IgnoredAny = serde::de::IgnoredAny => codex_turn_traces: Option<Arc<CodexTurnTraceMap>>,
    }
    {
        I codex_observed_priority_turns: Option<BTreeMap<String, bool>>,
    }
    retired {
        N retired_codex_priority_witnesses_uncapped: bool = false => codex_priority_witnesses_uncapped: bool,
    }
    {
        I codex_tier_replay: Option<codex_file_join::TierReplay>,
        D codex_counting: Option<Box<codex_usage_occurrence::CodexCounting>>,
        D current_selector: SelectorCapture,
        I session_cumulative_usage: Option<UsageTotals>,
        N codex_session_meta_seen: bool,
        N codex_record_seen: bool,
        U codex_creator_header_id: Option<String>,
        D codex_creator_evidence: Option<SessionAccountEvidence>,
        N codex_creator_evidence_conflicted: bool,
        I claude_desktop_identity: Option<SessionAccountEvidence>,
        I claude_desktop_spawn_lineage: Option<ClaudeDesktopSpawnLineage>,
        I claude_desktop_scheduled_task: bool,
        I claude_desktop_scheduled_task_id: Option<String>,
        N claude_owned_session_id_observed: bool,
        N claude_owned_session_id_conflicted: bool,
        D codex_ownership_boundary: CodexOwnershipBoundary,
        N codex_legacy_trigger_seen: bool,
        N codex_legacy_bootstrap_valid: bool,
    }
    retired {
        I retired_codex_parent_ownership_ledgers: serde::de::IgnoredAny = serde::de::IgnoredAny => codex_parent_ownership_ledgers: Option<Arc<Mutex<BTreeMap<String, CodexParentOwnershipLedger>>>>,
    }
    {
        N codex_sidecar_created_thread: bool,
        D codex_path_sidecar_candidates: Vec<CodexPathSidecarCandidate>,
        U codex_resolved_path_identity: Option<String>,
        N codex_sidecar_identity_ambiguous: bool,
        U codex_sidecar_parent: Option<(String, String)>,
        N codex_sidecar_child_created_at_nanos: Option<i128>,
        N codex_bind_seed_len: Option<u64>,
        I codex_sidecar_projected_next_ordinal: Option<u64>,
        U codex_parent_session_ref: Option<String>,
    }
    retired {
        I retired_codex_parent_signatures: serde::de::IgnoredAny = serde::de::IgnoredAny => codex_parent_signatures: Option<CodexParentPrefix>,
        H retired_codex_parent_prefix_digest: PrefixDigest = [0; 32] => codex_parent_prefix_digest: PrefixDigest,
        D retired_codex_parent_prefix_decided: Option<(u64, PrefixDigest, bool)> = None => codex_parent_prefix_decided: Option<(u64, PrefixDigest, bool)>,
        I retired_codex_parent_prefix_proof: serde::de::IgnoredAny = serde::de::IgnoredAny => codex_parent_prefix_proof: Option<(CodexParentPrefixProof, PrefixDigest)>,
        I retired_codex_parent_proof_used: serde::de::IgnoredAny = serde::de::IgnoredAny => codex_parent_proof_used: Option<(CodexParentPrefixProof, Option<CodexParentUnresolvable>)>,
        N retired_codex_parent_proof_mismatch: bool = false => codex_parent_proof_mismatch: bool,
        I retired_codex_parent_proof_refusal: serde::de::IgnoredAny = serde::de::IgnoredAny => codex_parent_proof_refusal: Option<ProofRefusal>,
        N retired_codex_proof_decision_only: bool = false => codex_proof_decision_only: bool,
        N retired_codex_boundary_buffer_count: u8 = 0 => codex_boundary_buffer_count: u8,
        H retired_codex_proof_ledger_row: Option<String> = None => codex_proof_ledger_row: Option<String>,
        H retired_codex_parent_ledger_identity_used: Option<String> = None => codex_parent_ledger_identity_used: Option<String>,
        D retired_codex_parent_unresolvable: Option<CodexParentUnresolvable> = None => codex_parent_unresolvable: Option<CodexParentUnresolvable>,
        N retired_codex_parent_ledger_consulted: bool = false => codex_parent_ledger_consulted: bool,
        N retired_codex_parent_signature_index: usize = 0 => codex_parent_signature_index: usize,
    }
    {
        N codex_native_created_thread_valid: bool,
        N codex_created_thread_native_only: bool,
        N codex_native_created_thread_header_nanos: Option<i128>,
        N codex_native_created_thread_last_nanos: Option<i128>,
        L codex_native_created_thread_task_turn_id: Option<String>,
        N codex_native_created_thread_first_turn_bound: bool,
    }
    retired {
        I retired_codex_physical_signatures: serde::de::IgnoredAny = serde::de::IgnoredAny => codex_physical_signatures: crate::owned_heap::OwnedVec<String>,
        N retired_codex_physical_signatures_complete: bool = true => codex_physical_signatures_complete: bool,
    }
    last {
        N codex_ordinal_expected: Option<u64>,
        N codex_ordinal_sequence_valid: bool,
        N codex_owned_record_seen: bool,
        N codex_is_fork: bool,
        N codex_inherited_usage_records_skipped: u64,
        N codex_duplicate_usage_records_skipped: u64,
        N codex_cumulative_reset_count: u64,
        D codex_context_curve_candidates: crate::owned_heap::OwnedVec<ContextCurveCandidatePoint>,
        D codex_context_curve_boundaries: crate::owned_heap::OwnedVec<ContextCurveCandidateBoundary>,
        N codex_context_curve_exact_supported: bool,
        H codex_last_usage_event_identity: Option<String>,
        E codex_legacy_bootstrap_buffer: Vec<Value>,
        I accepted_usage_totals: UsageTotals,
        I usage_buckets: BTreeMap<String, UsageBucketState>,
        D origin: SnapshotOrigin,
        U codex_root_session_ref: Option<String>,
        N codex_spawn_depth: Option<u64>,
        X codex_agent_label: Option<String>,
        I activity_tool_counts: BTreeMap<String, u64>,
        I activity_call_tools: BTreeMap<ActivityCallId, ActivityCallTool>,
        I activity_mcp_tool_counts: BTreeMap<String, u64>,
        I activity_mcp_tool_usage_counts: BTreeMap<String, u64>,
        I activity_mcp_call_ids: BTreeMap<String, bool>,
        I activity_capability_buckets: BTreeMap<(String, String, String), u64>,
        I seen_claude_capability_tool_uses: crate::owned_heap::OwnedMap<String, ()>,
        N activity_skills: BTreeSet<String>,
        I skill_use: scan::skill_use::SkillUse,
        N skill_detector_incomplete: bool,
        I activity_changed_file_hashes: BTreeSet<String>,
        N activity_patch_operations: u64,
        N activity_lines_added: u64,
        N activity_lines_deleted: u64,
        N activity_web_searches: u64,
        N activity_mcp_calls: u64,
        N activity_subagent_spawns: u64,
        U artifacts: Vec<SessionArtifact>,
        N artifacts_enabled: bool,
        N latency_duration_ms_sum: u64,
        N latency_duration_ms_count: u64,
        N latency_ttft_ms_sum: u64,
        N latency_ttft_ms_count: u64,
        N latency_duration_ms_max: u64,
        N latency_ttft_ms_max: u64,
        I claude_responses: ClaudeResponseBook,
        N claude_response_sequence: u64,
        N claude_response_record_count: usize,
        I claude_usage_request_ids: BTreeSet<String>,
        I claude_usage_occurrences: BTreeMap<String, ClaudeTranscriptUsageOccurrence>,
        N claude_request_identity_capture: bool,
        D claude_org_markers: Option<Box<claude_request_identity::OrgMarkers>>,
        I cache_observations: Option<CacheObservations>,
        I cache_requests: crate::owned_heap::OwnedVec<OwnedRequest>,
        N cache_requests_complete: bool,
        N claude_context_curve_identity_complete: bool,
        N claude_context_curve_request_index_complete: bool,
        N claude_context_curve_owned_start_proven: bool,
        D claude_file_birth: ClaudeFileBirth,
        L claude_fork_parent: Option<String>,
        I claude_money: Option<Box<claude_request_money::e2::FileFold>>,
        U tool_usage_counts: BTreeMap<String, u64>,
        N tool_usage_truncated: bool,
        I seen_pi_usage_keys: PiLedger,
        N dropped_usage_record_count: u64,
        N claude_last_user_ts: Option<String>,
        N claude_line_clocks: Option<(i128, i128)>,
        N peak_context_fill_tokens: u64,
        N first_turn_context_tokens: Option<u64>,
        N last_turn_context_tokens: Option<u64>,
        N first_turn_context_window_tokens: Option<u64>,
        N peak_context_fill_window_tokens: Option<u64>,
        N last_turn_context_window_tokens: Option<u64>,
        N compaction_count: u64,
        I compaction_timestamps: crate::owned_heap::OwnedVec<String>,
        D codex_compaction_sizes: CodexCompactionSizes,
        I counted_requests: Option<CountedRequests>,
        I codex_active: Option<ActiveClock>,
        D local_context_points: LocalContextPoints,
        I claude_compaction_observations: crate::owned_heap::OwnedVec<ClaudeCompactionObservation>,
        L claude_compaction_link_tip: Option<(u64, String)>,
        D session_start: Box<session_start::SessionStartState>,
        I codex_dictionary_slots: crate::snapshots::codex_dictionary_slots::CodexDictionarySlots,
        I codex_sidecar_binding: Option<String>,
    }
}

#[cfg(test)]
mod retired_slot_tests {
    use super::*;

    /// [format] Retired head slots always write the previous empty bytes;
    /// decoded state cannot restore a legacy decision or retained allocation.
    #[test]
    fn retired_head_slots_are_inert_and_keep_empty_bytes() {
        for source in [
            SnapshotSource::ClaudeCode,
            SnapshotSource::Pi,
            SnapshotSource::Codex,
        ] {
            let acc = SnapshotAccumulator::new(source);
            let empty = Enc::count_write(usize::MAX, |e| put_fields(&acc, e)).unwrap();
            assert_eq!(
                Enc::count_write(usize::MAX, |e| put_fields(&acc, e)).unwrap(),
                empty
            );
            let mut d = Dec::new(&empty);
            let restored = take_fields(&mut d).unwrap();
            assert_eq!(restored.source, source);
            d.finish().unwrap();
            assert_eq!(
                Enc::count_write(usize::MAX, |e| put_fields(&restored, e)).unwrap(),
                empty
            );
        }
    }

    /// [format] Shipped ordinal 3 remains readable, and no writer emits it.
    #[test]
    fn ownership_ordinal_three_is_a_decode_only_tombstone() {
        let mut d = Dec::new(&[3]);
        let retired = CodexOwnershipBoundary::take(&mut d).unwrap();
        d.finish().unwrap();
        assert!(matches!(
            retired,
            CodexOwnershipBoundary::AwaitingParentPrefix
        ));
        assert!(Enc::count_write(usize::MAX, |e| retired.put(e)).is_err());
        assert_eq!(
            Enc::count_write(usize::MAX, |e| CodexOwnershipBoundary::AllLocal.put(e)).unwrap(),
            [1]
        );
    }
}

#[cfg(test)]
#[path = "tail_source/repository_binding_tests.rs"]
mod repository_binding_tests;

/// Edit only a synthetic stored device witness, preserving the opaque head
/// identity and reduction through their owning codec. No production writer.
#[cfg(test)]
pub(in crate::snapshots) fn renumber_device_for_test(body: &[u8], key: &str) -> Vec<u8> {
    let mut decoder = Dec::new(body);
    let identity = HeadIdentity::take(&mut decoder).unwrap();
    let mut certificate = DurableCertificate::take(&mut decoder).unwrap();
    certificate.device ^= 1;
    let mut file = std::fs::File::open(key).unwrap();
    assert!(
        certificate
            .restore_grown_counted(
                &mut file,
                crate::transcript_acquisition::Scope("e2-pipeline".into()),
                None,
                None,
            )
            .is_ok(),
        "a renumbered device keeps the certificate"
    );
    let mut edited = Enc::count_write(usize::MAX, |encoder| {
        identity.put(encoder)?;
        certificate.put(encoder)
    })
    .unwrap();
    edited.extend_from_slice(&body[body.len() - decoder.remaining()..]);
    edited
}

#[cfg(test)]
pub(in crate::snapshots) mod historical_codex;

#[cfg(test)]
mod tests;
