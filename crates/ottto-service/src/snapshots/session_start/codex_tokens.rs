//! Exact token counts of a Codex session start (`start_tokens_*`): the
//! per-start token state, its stored bytes (the layout-1 token state inside
//! the Codex prelude fact's version-2 extension), the request-1 pairing proof
//! and the reason precedence.
//!
//! Every fresh Codex start this build reads from its first owned header gets
//! a state. It stays `Open` until request 1 is decided, then seals once and
//! is never recomputed: the sealed request-1 breakdown and the sealed
//! group or reason are what every later body sends. The outcome is a pure
//! function of the owned prefix bytes, so any route that re-reads those bytes
//! seals the same outcome; a stored seal is reused only when the fresh read
//! reaches the same opening (the same [`OpeningProof`]).
//!
//! Heap-free: every field is inline, so the state adds no charged heap.

use crate::durable_tail_codec::{Corrupt, Dec, Durable, Enc, Refuse};

/// The 7 token parts, in wire order.
pub(in crate::snapshots) const TOKEN_PARTS: usize = 7;
pub(in crate::snapshots) const SYSTEM: usize = 0;
pub(in crate::snapshots) const INSTRUCTIONS: usize = 1;
pub(in crate::snapshots) const SKILLS: usize = 2;
pub(in crate::snapshots) const MCP_NAMES: usize = 3;
pub(in crate::snapshots) const HOOKS_ENV: usize = 4;
pub(in crate::snapshots) const PROMPT: usize = 5;
pub(in crate::snapshots) const OTHER: usize = 6;

/// `start_tokens_unavailable`, with its stored id. Lower ids win when more
/// than one applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(in crate::snapshots) enum Reason {
    NotFreshStart = 1,
    CountedBeforeUpdate = 2,
    Request1Unproven = 3,
    MeterUnavailable = 4,
    ProviderNotSupported = 5,
    OriginatorGated = 6,
    ModelNotSupported = 7,
    SystemMismatch = 8,
    InputNotSupported = 9,
}

impl Reason {
    pub(in crate::snapshots) fn wire(self) -> &'static str {
        match self {
            Self::NotFreshStart => "not_fresh_start",
            Self::CountedBeforeUpdate => "counted_before_update",
            Self::Request1Unproven => "request1_unproven",
            Self::MeterUnavailable => "meter_unavailable",
            Self::ProviderNotSupported => "provider_not_supported",
            Self::OriginatorGated => "originator_gated",
            Self::ModelNotSupported => "model_not_supported",
            Self::SystemMismatch => "system_mismatch",
            Self::InputNotSupported => "input_not_supported",
        }
    }

    fn from_id(id: u8) -> Option<Self> {
        Some(match id {
            1 => Self::NotFreshStart,
            2 => Self::CountedBeforeUpdate,
            3 => Self::Request1Unproven,
            4 => Self::MeterUnavailable,
            5 => Self::ProviderNotSupported,
            6 => Self::OriginatorGated,
            7 => Self::ModelNotSupported,
            8 => Self::SystemMismatch,
            9 => Self::InputNotSupported,
            _ => return None,
        })
    }
}

/// Keeps the higher-precedence (lower-id) reason.
pub(in crate::snapshots) fn worst(current: Option<Reason>, new: Reason) -> Option<Reason> {
    Some(current.map_or(new, |current| current.min(new)))
}

/// The exact request-1 models the counts are proved for.
pub(in crate::snapshots) const SUPPORTED_MODELS: [&str; 7] = [
    "gpt-6.2-sol",
    "gpt-6.1-sol",
    "gpt-6-sol",
    "gpt-6-luna",
    "gpt-6-astra",
    "gpt-5.6-sol",
    "gpt-5.6-luna",
];
pub(in crate::snapshots) const SUPPORTED_ORIGINATOR: &str = "codex_exec";
pub(in crate::snapshots) const SUPPORTED_PROVIDER: &str = "openai";

/// Whether `session_meta.base_instructions` may stand in for System when
/// request 1 logs no copy: the cell-tested `codex_exec` releases
/// 0.162.0 through 0.169.x, no prerelease.
pub(in crate::snapshots) fn metadata_system_tested(version: &str) -> bool {
    let mut parts = version.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let number = |part: &str| {
        (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse::<u32>().ok())
            .flatten()
    };
    matches!(
        (number(major), number(minor), number(patch)),
        (Some(0), Some(162..=169), Some(_))
    )
}

/// The request-1 breakdown a start sends (`first_request_*`): Codex logs no
/// cache writes, so both stay `None`, as today.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::snapshots) struct Breakdown {
    pub(in crate::snapshots) uncached_input: u64,
    pub(in crate::snapshots) cache_read: u64,
}

/// What identifies one opening, so a stored seal applies only to the same
/// start: the paired native response, the sealed Breakdown, the first-turn total,
/// the 7 chars twins (System as selected) and the route that owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::snapshots) struct OpeningProof {
    pub(in crate::snapshots) response: [u8; 32],
    pub(in crate::snapshots) first_turn: u64,
    pub(in crate::snapshots) chars: [u64; TOKEN_PARTS],
    /// The ordered request-1 input: see [`Provisional::blocks`].
    pub(in crate::snapshots) blocks: u64,
    /// 0 singleton, 1 first member of a continuous group, 2 independent member.
    pub(in crate::snapshots) route: u8,
}

/// Where System came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::snapshots) enum SystemSource {
    #[default]
    Metadata = 0,
    LoggedCopy = 1,
}

/// One System source as seen: its digest (H), UTF-16 units and, once
/// counted, its tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::snapshots) struct SystemText {
    pub(in crate::snapshots) digest: [u8; 32],
    pub(in crate::snapshots) units: u64,
    pub(in crate::snapshots) tokens: Option<u64>,
}

/// The token-input evidence of an open start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::snapshots) struct Provisional {
    /// The best reason known so far (excluding request-1 and route reasons).
    pub(in crate::snapshots) reason: Option<Reason>,
    /// The header gates passed: the meter may count.
    pub(in crate::snapshots) counting: bool,
    /// The meter failed on this start: `meter_unavailable` at seal (kept
    /// apart from `reason`, so no gate reason hides behind it).
    pub(in crate::snapshots) meter_failed: bool,
    pub(in crate::snapshots) metadata_tested: bool,
    pub(in crate::snapshots) route: u8,
    /// Tokens per part (System excluded: it is chosen at seal).
    pub(in crate::snapshots) parts: [u64; TOKEN_PARTS],
    /// A running digest of every counted request-1 block's part, UTF-16
    /// units and text bytes, in order: two readings of the same opening
    /// agree on it, and a rewritten block of equal length does not.
    pub(in crate::snapshots) blocks: u64,
    pub(in crate::snapshots) metadata: Option<SystemText>,
    pub(in crate::snapshots) logged: Option<SystemText>,
    /// Logged System copies seen; `u8::MAX` once two copies differ.
    pub(in crate::snapshots) logged_copies: u8,
    /// The first request-1 model's index in [`SUPPORTED_MODELS`], 0xff when
    /// unsupported; `None` until a turn context names one.
    pub(in crate::snapshots) model: Option<u8>,
    /// Token input closed (the earlier of the legacy close and this state's).
    pub(in crate::snapshots) input_closed: bool,
    pub(in crate::snapshots) pairing: Pairing,
    /// What a Full read learned of the stored start before re-reading it.
    pub(in crate::snapshots) prior: Prior,
}

/// The stored start a Full read re-derives (`seed`): a version 1 fact (a
/// non-counting build began it, and it was sent as `counted_before_update`
/// with today's breakdown), or this build's seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::snapshots) enum Prior {
    #[default]
    None,
    /// A version 1 fact, with its opening's identity digest (the session's
    /// start time and directory): a seed for another session is dropped.
    V1(u64),
    Sealed(OpeningProof, Outcome),
}

/// The two request-1 usage halves and what may still fence them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::snapshots) struct Pairing {
    /// The admitted `token_count` that filled `requests[0]`: (input, cached).
    pub(in crate::snapshots) ui: Option<(u64, u64)>,
    /// The first strict native record: (input, cached) and its response id
    /// digest.
    pub(in crate::snapshots) native: Option<(u64, u64, [u8; 32])>,
    /// The hash of the turn the UI half was admitted in.
    pub(in crate::snapshots) turn: Option<u64>,
    /// A fence fired after input close: request 1 is unproven.
    pub(in crate::snapshots) fenced: bool,
}

/// A decided start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::snapshots) struct Sealed {
    pub(in crate::snapshots) breakdown: Option<Breakdown>,
    pub(in crate::snapshots) outcome: Outcome,
    pub(in crate::snapshots) proof: OpeningProof,
    pub(in crate::snapshots) system_chars: u64,
    pub(in crate::snapshots) system_source: SystemSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::snapshots) enum Outcome {
    Group([u64; TOKEN_PARTS]),
    Reason(Reason),
}

/// The token state of one Codex start.
#[allow(
    clippy::large_enum_variant,
    reason = "inline by design: heap-free, no allocation per start, held in the boxed SessionStartState"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(in crate::snapshots) enum CodexStartTokens {
    /// This build has not read the start's first owned header.
    #[default]
    Unknown,
    /// The prelude fact was version 1: a build that did not count began it.
    RestoredV1,
    /// A Full read before its header: what it learned of the stored start.
    /// Never stored.
    Seeded(Prior),
    Open(Provisional),
    Sealed(Sealed),
}

// Every variant is inline: no owned heap.
impl crate::heap_layout_bound::HeapLayoutBound for CodexStartTokens {
    const INLINE_ONLY: bool = true;
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        c.add(0)
    }
}

// ---- stored bytes ---------------------------------------------------------

const KIND_OPEN: u8 = 0;
const KIND_GROUP: u8 = 1;
const KIND_REASON: u8 = 2;

fn put_system(e: &mut Enc<'_>, text: &Option<SystemText>) -> Result<(), Refuse> {
    text.is_some().put(e)?;
    if let Some(text) = text {
        e.raw(&text.digest)?;
        text.units.put(e)?;
        text.tokens.put(e)?;
    }
    Ok(())
}

fn take_system(d: &mut Dec<'_>) -> Result<Option<SystemText>, Corrupt> {
    if !bool::take(d)? {
        return Ok(None);
    }
    Ok(Some(SystemText {
        digest: d.raw(32)?.try_into().map_err(|_| Corrupt)?,
        units: Durable::take(d)?,
        tokens: Durable::take(d)?,
    }))
}

fn put_parts(e: &mut Enc<'_>, parts: &[u64; TOKEN_PARTS]) -> Result<(), Refuse> {
    parts.iter().try_for_each(|part| e.varint(*part))
}

fn take_parts(d: &mut Dec<'_>) -> Result<[u64; TOKEN_PARTS], Corrupt> {
    let mut parts = [0; TOKEN_PARTS];
    for part in &mut parts {
        *part = d.varint()?;
    }
    Ok(parts)
}

fn put_proof(e: &mut Enc<'_>, proof: &OpeningProof) -> Result<(), Refuse> {
    e.raw(&proof.response)?;
    e.varint(proof.first_turn)?;
    put_parts(e, &proof.chars)?;
    proof.blocks.put(e)?;
    e.raw(&[proof.route])
}

fn take_proof(d: &mut Dec<'_>) -> Result<OpeningProof, Corrupt> {
    let response = d.raw(32)?.try_into().map_err(|_| Corrupt)?;
    let first_turn = d.varint()?;
    let chars = take_parts(d)?;
    let blocks = Durable::take(d)?;
    let route = d.raw(1)?[0];
    if route > 2 {
        return Err(Corrupt);
    }
    Ok(OpeningProof {
        response,
        first_turn,
        chars,
        blocks,
        route,
    })
}

fn put_outcome(e: &mut Enc<'_>, outcome: &Outcome) -> Result<(), Refuse> {
    match outcome {
        Outcome::Group(parts) => {
            e.raw(&[KIND_GROUP])?;
            put_parts(e, parts)
        }
        Outcome::Reason(reason) => e.raw(&[KIND_REASON, *reason as u8]),
    }
}

fn take_outcome(kind: u8, d: &mut Dec<'_>) -> Result<Outcome, Corrupt> {
    match kind {
        KIND_GROUP => Ok(Outcome::Group(take_parts(d)?)),
        KIND_REASON => Ok(Outcome::Reason(
            Reason::from_id(d.raw(1)?[0]).ok_or(Corrupt)?,
        )),
        _ => Err(Corrupt),
    }
}

impl CodexStartTokens {
    /// What a Full read keeps of this stored state for its re-derivation.
    pub(in crate::snapshots) fn prior(&self) -> Prior {
        match self {
            // Its identity is the session's (`SessionStartState::codex_seed`).
            Self::RestoredV1 => Prior::V1(0),
            Self::Sealed(sealed) => Prior::Sealed(sealed.proof, sealed.outcome),
            Self::Open(open) => open.prior,
            Self::Unknown | Self::Seeded(_) => Prior::None,
        }
    }

    /// Whether this state is written in the fact's extension (version 2).
    pub(in crate::snapshots) fn stored(&self) -> bool {
        matches!(self, Self::Open(_) | Self::Sealed(_))
    }

    /// The extension header bytes after the layout: `seal | request1 |
    /// has_breakdown | Breakdown`. The rollback floor reads exactly these.
    pub(in crate::snapshots) fn put_header(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        let (seal, request1, breakdown) = match self {
            Self::Open(_) => (0u8, 0u8, None),
            Self::Sealed(sealed) => match sealed.breakdown {
                Some(breakdown) => (1, 1, Some(breakdown)),
                None => (1, 2, None),
            },
            Self::Unknown | Self::RestoredV1 | Self::Seeded(_) => {
                return Err(Refuse::NonEmpty("CodexStartTokens.unstored"));
            }
        };
        e.raw(&[seal, request1])?;
        breakdown.is_some().put(e)?;
        if let Some(breakdown) = breakdown {
            breakdown.uncached_input.put(e)?;
            breakdown.cache_read.put(e)?;
            None::<u64>.put(e)?;
            None::<u64>.put(e)?;
        }
        Ok(())
    }

    /// The layout-1 token state (written length-prefixed after the header).
    pub(in crate::snapshots) fn put_state(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        match self {
            Self::Open(open) => {
                e.raw(&[KIND_OPEN])?;
                open.reason.map_or(0, |reason| reason as u8).put(e)?;
                e.raw(&[
                    u8::from(open.counting) | (u8::from(open.meter_failed) << 1),
                    u8::from(open.metadata_tested),
                    open.route,
                    open.logged_copies,
                    u8::from(open.input_closed),
                ])?;
                put_parts(e, &open.parts)?;
                open.blocks.put(e)?;
                put_system(e, &open.metadata)?;
                put_system(e, &open.logged)?;
                open.model.put(e)?;
                let pairing = &open.pairing;
                pairing.ui.map(|(i, c)| [i, c]).put(e)?;
                pairing.native.is_some().put(e)?;
                if let Some((input, cached, response)) = pairing.native {
                    input.put(e)?;
                    cached.put(e)?;
                    e.raw(&response)?;
                }
                pairing.turn.put(e)?;
                pairing.fenced.put(e)?;
                match open.prior {
                    Prior::None => e.raw(&[0]),
                    Prior::V1(identity) => {
                        e.raw(&[1])?;
                        identity.put(e)
                    }
                    Prior::Sealed(proof, outcome) => {
                        e.raw(&[2])?;
                        put_proof(e, &proof)?;
                        put_outcome(e, &outcome)
                    }
                }
            }
            Self::Sealed(sealed) => {
                put_outcome(e, &sealed.outcome)?;
                put_proof(e, &sealed.proof)?;
                sealed.system_chars.put(e)?;
                e.raw(&[sealed.system_source as u8])
            }
            Self::Unknown | Self::RestoredV1 | Self::Seeded(_) => {
                Err(Refuse::NonEmpty("CodexStartTokens.unstored"))
            }
        }
    }

    /// The state a layout-1 extension stored. `seal`, `request1` and the Breakdown
    /// come from the header (already validated by the reader); the token
    /// state must agree with them and be consumed exactly.
    pub(in crate::snapshots) fn take_state(
        seal: u8,
        breakdown: Option<Breakdown>,
        state: &[u8],
    ) -> Result<Self, Corrupt> {
        let mut d = Dec::new(state);
        let kind = d.raw(1)?[0];
        let tokens = match (seal, kind) {
            (0, KIND_OPEN) => {
                let reason = match u8::take(&mut d)? {
                    0 => None,
                    id => Some(Reason::from_id(id).ok_or(Corrupt)?),
                };
                let flags = d.raw(5)?;
                let flag = |byte: u8| match byte {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(Corrupt),
                };
                if flags[0] > 3 {
                    return Err(Corrupt);
                }
                let (counting, meter_failed) = (flags[0] & 1 == 1, flags[0] & 2 == 2);
                let (metadata_tested, route, logged_copies, input_closed) =
                    (flag(flags[1])?, flags[2], flags[3], flag(flags[4])?);
                if route > 2 {
                    return Err(Corrupt);
                }
                let parts = take_parts(&mut d)?;
                let blocks = Durable::take(&mut d)?;
                let metadata = take_system(&mut d)?;
                let logged = take_system(&mut d)?;
                let model = Durable::take(&mut d)?;
                let ui = <Option<[u64; 2]> as Durable>::take(&mut d)?.map(|[i, c]| (i, c));
                let native = if bool::take(&mut d)? {
                    Some((
                        u64::take(&mut d)?,
                        u64::take(&mut d)?,
                        d.raw(32)?.try_into().map_err(|_| Corrupt)?,
                    ))
                } else {
                    None
                };
                let turn = Durable::take(&mut d)?;
                let fenced = bool::take(&mut d)?;
                let prior = match d.raw(1)?[0] {
                    0 => Prior::None,
                    1 => Prior::V1(u64::take(&mut d)?),
                    2 => {
                        let proof = take_proof(&mut d)?;
                        let kind = d.raw(1)?[0];
                        Prior::Sealed(proof, take_outcome(kind, &mut d)?)
                    }
                    _ => return Err(Corrupt),
                };
                Self::Open(Provisional {
                    reason,
                    counting,
                    meter_failed,
                    metadata_tested,
                    route,
                    parts,
                    blocks,
                    metadata,
                    logged,
                    logged_copies,
                    model,
                    input_closed,
                    pairing: Pairing {
                        ui,
                        native,
                        turn,
                        fenced,
                    },
                    prior,
                })
            }
            (1, KIND_GROUP | KIND_REASON) => {
                if kind == KIND_GROUP && breakdown.is_none() {
                    return Err(Corrupt);
                }
                let outcome = take_outcome(kind, &mut d)?;
                let proof = take_proof(&mut d)?;
                let system_chars = Durable::take(&mut d)?;
                let system_source = match d.raw(1)?[0] {
                    0 => SystemSource::Metadata,
                    1 => SystemSource::LoggedCopy,
                    _ => return Err(Corrupt),
                };
                Self::Sealed(Sealed {
                    breakdown,
                    outcome,
                    proof,
                    system_chars,
                    system_source,
                })
            }
            _ => return Err(Corrupt),
        };
        d.finish()?;
        Ok(tokens)
    }
}

// ---- sending ----------------------------------------------------------------

impl CodexStartTokens {
    /// The token group or reason a measured Codex start sends: the sealed
    /// outcome, `counted_before_update` for a start a non-counting build
    /// began, nothing while the start is open or unseen.
    pub(in crate::snapshots) fn emit(&self, start: &mut super::SnapshotSessionStart) {
        let reason = match self {
            Self::Sealed(Sealed {
                outcome: Outcome::Group(parts),
                ..
            }) if start.start_parts_method.is_some() => {
                start.start_tokens_method = Some(crate::start_token_meter::METHOD);
                [
                    start.start_tokens_system,
                    start.start_tokens_instructions,
                    start.start_tokens_skills,
                    start.start_tokens_mcp_names,
                    start.start_tokens_hooks_env,
                    start.start_tokens_prompt,
                    start.start_tokens_other,
                ] = parts.map(Some);
                return;
            }
            // Sealed beside chars, which are always present then.
            Self::Sealed(Sealed {
                outcome: Outcome::Group(_),
                ..
            }) => Reason::InputNotSupported,
            Self::Sealed(Sealed {
                outcome: Outcome::Reason(reason),
                ..
            }) => *reason,
            Self::RestoredV1 => Reason::CountedBeforeUpdate,
            // A start a non-counting build began, re-read and still pending:
            // it keeps the reason it was sent with until it seals.
            Self::Seeded(
                Prior::V1(_) | Prior::Sealed(_, Outcome::Reason(Reason::CountedBeforeUpdate)),
            )
            | Self::Open(Provisional {
                prior: Prior::V1(_) | Prior::Sealed(_, Outcome::Reason(Reason::CountedBeforeUpdate)),
                ..
            }) => Reason::CountedBeforeUpdate,
            Self::Unknown | Self::Seeded(_) | Self::Open(_) => return,
        };
        start.start_tokens_unavailable = Some(reason.wire());
    }
}

// ---- deciding ---------------------------------------------------------------

/// Everything the seal needs besides the provisional evidence.
pub(in crate::snapshots) struct SealInputs {
    /// `requests[0]` as admitted: (context, cached), when present.
    pub(in crate::snapshots) request0: Option<(u64, u64)>,
    pub(in crate::snapshots) first_turn: Option<u64>,
    /// The 7 chars twins, System as the legacy projection gives it (`None`
    /// when the Codex chars are not measurable).
    pub(in crate::snapshots) chars: Option<[u64; TOKEN_PARTS]>,
    /// The meter failed at least once on this start.
    pub(in crate::snapshots) meter_failed: bool,
    /// The breakdown today's rule sends for this prefix (a v1 prior keeps it).
    pub(in crate::snapshots) legacy_breakdown: Option<Breakdown>,
}

impl Provisional {
    /// Folds one counted request-1 block into [`Self::blocks`].
    pub(in crate::snapshots) fn note_block(&mut self, part: usize, units: u64, text: &str) {
        self.blocks = fnv(
            self.blocks ^ 0xcbf2_9ce4_8422_2325,
            (part as u64)
                .to_le_bytes()
                .into_iter()
                .chain(units.to_le_bytes())
                .chain((text.len() as u64).to_le_bytes())
                .chain(text.bytes()),
        );
    }

    /// Seals the start. Request 1 is proven only when both halves agree with
    /// `requests[0]` and the first-turn total and no fence fired.
    pub(in crate::snapshots) fn seal(&self, inputs: &SealInputs) -> Sealed {
        let pairing = &self.pairing;
        let proven = match (
            pairing.ui,
            pairing.native,
            inputs.request0,
            inputs.first_turn,
        ) {
            (Some(ui), Some((input, cached, _)), Some(request0), Some(first_turn)) => {
                !pairing.fenced
                    && ui == (input, cached)
                    && request0 == ui
                    && first_turn == input
                    && cached <= input
                    && input > 0
            }
            _ => false,
        };
        let breakdown = proven.then(|| {
            let (input, cached) = pairing.ui.expect("proven has the UI half");
            Breakdown {
                uncached_input: input - cached,
                cache_read: cached,
            }
        });
        // System: a single logged copy (or identical copies) wins; metadata
        // only when no copy was logged and the version is cell-tested.
        let (system, system_source, mut reason) = self.select_system();
        // A group needs a supported model named before input closed.
        if self
            .model
            .is_none_or(|model| usize::from(model) >= SUPPORTED_MODELS.len())
        {
            reason = worst(reason, Reason::ModelNotSupported);
        }
        // Nothing but the meter stands between this start and a group.
        let clean = proven && reason.is_none() && self.reason.is_none();
        if let Some(known) = self.reason {
            reason = worst(reason, known);
        }
        let mut chars = inputs.chars;
        if let (Some(chars), SystemSource::LoggedCopy, Some(system)) =
            (chars.as_mut(), system_source, system)
        {
            chars[SYSTEM] = system.units;
        }
        let system_chars = chars.map_or(0, |chars| chars[SYSTEM]);
        if inputs.meter_failed || self.meter_failed {
            reason = worst(reason, Reason::MeterUnavailable);
        }
        if !proven {
            reason = worst(reason, Reason::Request1Unproven);
        }
        let mut parts = self.parts;
        parts[SYSTEM] = system.and_then(|text| text.tokens).unwrap_or(0);
        let group_valid = match (
            chars,
            system.and_then(|text| text.tokens),
            inputs.first_turn,
        ) {
            (Some(chars), Some(_), Some(first_turn)) => {
                let shape = parts.iter().zip(chars).all(|(&tokens, chars)| {
                    if chars == 0 {
                        tokens == 0
                    } else {
                        tokens > 0 && tokens <= chars.saturating_mul(3)
                    }
                });
                let sum = parts
                    .iter()
                    .try_fold(0u64, |sum, &tokens| sum.checked_add(tokens));
                shape && sum.is_some_and(|sum| sum <= first_turn)
            }
            _ => false,
        };
        if !group_valid {
            reason = worst(reason, Reason::InputNotSupported);
        }
        let mut outcome = match reason {
            Some(reason) => Outcome::Reason(reason),
            None => Outcome::Group(parts),
        };
        let proof = OpeningProof {
            response: pairing.native.map_or([0; 32], |(_, _, response)| response),
            first_turn: inputs.first_turn.unwrap_or(0),
            chars: chars.unwrap_or_default(),
            // The ordered input, bound to the System chosen and the gate
            // evidence (model, version), so a stored seal applies only to
            // the same opening.
            blocks: fnv(
                self.blocks,
                system
                    .map_or([0; 32], |text| text.digest)
                    .into_iter()
                    .chain([
                        system_source as u8,
                        self.model.unwrap_or(0xfe),
                        u8::from(self.metadata_tested),
                    ])
                    // The paired split, so a reused group never sits beside
                    // another breakdown.
                    .chain(pairing.ui.map_or([0; 16], |(input, cached)| {
                        let mut bytes = [0; 16];
                        bytes[..8].copy_from_slice(&input.to_le_bytes());
                        bytes[8..].copy_from_slice(&cached.to_le_bytes());
                        bytes
                    })),
            ),
            route: self.route,
        };
        let mut breakdown = breakdown;
        match self.prior {
            // The same opening, sealed before as a group: a meter failure on
            // this read re-sends that group instead of erasing it, but only
            // when the pairing is proven again and no other reason applies.
            Prior::Sealed(stored, stored_outcome @ Outcome::Group(_))
                if self.meter_failed
                    && clean
                    && stored == proof
                    && outcome == Outcome::Reason(Reason::MeterUnavailable) =>
            {
                outcome = stored_outcome;
            }
            // Sent before as `counted_before_update` with today's breakdown:
            // only a proven re-read may send a group; otherwise it stays as
            // sent, its breakdown never newly omitted.
            // A start sealed as `counted_before_update` keeps that rule on
            // every later re-read.
            Prior::V1(_) | Prior::Sealed(_, Outcome::Reason(Reason::CountedBeforeUpdate))
                if breakdown.is_none() || !matches!(outcome, Outcome::Group(_)) =>
            {
                outcome = Outcome::Reason(Reason::CountedBeforeUpdate);
                breakdown = inputs.legacy_breakdown;
            }
            _ => {}
        }
        Sealed {
            breakdown,
            outcome,
            proof,
            system_chars,
            system_source,
        }
    }

    /// The System text and its source, or the reason it cannot be chosen.
    fn select_system(&self) -> (Option<SystemText>, SystemSource, Option<Reason>) {
        match (self.logged, self.metadata) {
            (Some(_), _) if self.logged_copies == u8::MAX => {
                (None, SystemSource::LoggedCopy, Some(Reason::SystemMismatch))
            }
            (Some(logged), Some(metadata)) if logged.digest != metadata.digest => (
                Some(logged),
                SystemSource::LoggedCopy,
                Some(Reason::SystemMismatch),
            ),
            (Some(logged), _) => (Some(logged), SystemSource::LoggedCopy, None),
            (None, Some(metadata)) if self.metadata_tested => {
                (Some(metadata), SystemSource::Metadata, None)
            }
            (None, _) => (
                None,
                SystemSource::Metadata,
                Some(Reason::InputNotSupported),
            ),
        }
    }
}

#[cfg(test)]
mod tests;

/// 64-bit FNV-1a over `bytes`, continuing from `h`.
fn fnv(mut h: u64, bytes: impl IntoIterator<Item = u8>) -> u64 {
    for byte in bytes {
        h ^= u64::from(byte);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}
