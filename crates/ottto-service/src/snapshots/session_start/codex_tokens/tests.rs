use super::super::{FirstRequestParts, SealedCodexStart, SessionStartState};
use super::*;

fn text(byte: u8, units: u64, tokens: u64) -> SystemText {
    SystemText {
        digest: [byte; 32],
        units,
        tokens: Some(tokens),
    }
}

/// A counted, paired, tested start: every rule passes.
fn passing() -> (Provisional, SealInputs) {
    let open = Provisional {
        counting: true,
        metadata_tested: true,
        parts: [0, 30, 20, 10, 40, 5, 15],
        metadata: Some(text(7, 400, 100)),
        logged: Some(text(7, 400, 100)),
        logged_copies: 1,
        model: Some(0),
        input_closed: true,
        pairing: Pairing {
            ui: Some((1_000, 600)),
            native: Some(NativeHalf {
                input: 1_000,
                cached: 600,
                response: [9; 32],
            }),
            turn: Some(42),
            fenced: false,
        },
        ..Provisional::default()
    };
    let inputs = SealInputs {
        request0: Some((1_000, 600)),
        first_turn: Some(1_000),
        chars: Some([400, 120, 80, 40, 160, 20, 60]),
        legacy_breakdown: Some(Breakdown {
            uncached_input: 400,
            cache_read: 600,
        }),
    };
    (open, inputs)
}

#[test]
fn a_proven_counted_start_seals_its_group_and_todays_breakdown() {
    let (open, inputs) = passing();
    let sealed = open.seal(&inputs);
    assert_eq!(
        sealed.breakdown,
        Some(Breakdown {
            uncached_input: 400,
            cache_read: 600
        })
    );
    assert_eq!(sealed.outcome, Outcome::Group([100, 30, 20, 10, 40, 5, 15]));
    assert_eq!(sealed.system_source, SystemSource::LoggedCopy);
    assert_eq!(sealed.proof.response, [9; 32]);
}

#[test]
fn stored_model_indexes_are_stable_across_rollback() {
    assert_eq!(
        SUPPORTED_MODELS,
        [
            "gpt-6.2-sol",
            "gpt-6.1-sol",
            "gpt-6-sol",
            "gpt-6-luna",
            "gpt-6-astra",
            "gpt-5.6-sol",
            "gpt-5.6-luna",
            "gpt-6.2-astra",
        ]
    );

    let (mut open, inputs) = passing();
    open.model = Some(super::super::codex_model_index("gpt-6.2-astra"));
    let tokens = CodexStartTokens::Open(open);
    let state = Enc::count_write(usize::MAX, |e| tokens.put_state(e)).unwrap();
    let CodexStartTokens::Open(restored) = CodexStartTokens::take_state(0, None, &state).unwrap()
    else {
        panic!("expected an open start");
    };
    assert_eq!(restored.model, Some(7));
    let previous_models = &SUPPORTED_MODELS[..7];
    assert_eq!(model_name(previous_models, 7), None);
    assert_eq!(model_name(previous_models, u8::MAX), None);
    assert_eq!(
        restored.seal_with_models(&inputs, previous_models).outcome,
        Outcome::Reason(Reason::ModelNotSupported)
    );
}

#[test]
fn a_fence_or_a_disagreeing_half_is_unproven_and_has_no_breakdown() {
    for change in 0..5 {
        let (mut open, mut inputs) = passing();
        match change {
            0 => open.pairing.fenced = true,
            1 => open.pairing.native.as_mut().unwrap().cached = 599,
            2 => inputs.request0 = Some((1_001, 600)),
            3 => inputs.first_turn = Some(999),
            _ => open.pairing.native = None,
        }
        let sealed = open.seal(&inputs);
        assert_eq!(sealed.breakdown, None, "change {change}");
        assert_eq!(sealed.outcome, Outcome::Reason(Reason::Request1Unproven));
    }
}

#[test]
fn precedence_keeps_the_lowest_reason() {
    let (mut open, inputs) = passing();
    open.reason = Some(Reason::OriginatorGated);
    assert_eq!(
        open.seal(&inputs).outcome,
        Outcome::Reason(Reason::OriginatorGated)
    );
    open.meter_failed = true;
    let mut failed = inputs;
    assert_eq!(
        open.seal(&failed).outcome,
        Outcome::Reason(Reason::MeterUnavailable)
    );
    failed.first_turn = None;
    assert_eq!(
        open.seal(&failed).outcome,
        Outcome::Reason(Reason::Request1Unproven)
    );
    // A gated but paired start keeps today's Breakdown.
    let (mut gated, inputs) = passing();
    gated.reason = Some(Reason::OriginatorGated);
    assert!(gated.seal(&inputs).breakdown.is_some());
}

#[test]
fn system_is_chosen_once() {
    // Differing logged copy and metadata: an observed conflict.
    let (mut open, inputs) = passing();
    open.metadata = Some(text(8, 400, 100));
    assert_eq!(
        open.seal(&inputs).outcome,
        Outcome::Reason(Reason::SystemMismatch)
    );
    // Without a logged copy, only a tested codex_exec release can use metadata.
    for (originator, version, expected) in [
        (
            "codex_exec",
            "0.165.0",
            Outcome::Group([100, 30, 20, 10, 40, 5, 15]),
        ),
        (
            "codex_exec",
            "0.165.0-pre",
            Outcome::Reason(Reason::InputNotSupported),
        ),
        (
            "Codex Desktop",
            "0.165.0",
            Outcome::Reason(Reason::InputNotSupported),
        ),
    ] {
        let header = serde_json::json!({"originator": originator, "cli_version": version,
            "model_provider": "openai"});
        let (mut open, inputs) = passing();
        let gates = super::super::open_codex_tokens(&header, false);
        open.reason = gates.reason;
        open.metadata_tested = gates.metadata_tested;
        open.logged = None;
        open.logged_copies = 0;
        let sealed = open.seal(&inputs);
        assert_eq!(sealed.system_source, SystemSource::Metadata);
        assert_eq!(sealed.outcome, expected, "{originator} {version}");
    }
    // A logged copy without metadata is System; its chars replace metadata's.
    let (mut open, mut inputs) = passing();
    open.metadata = None;
    open.logged = Some(text(5, 300, 90));
    inputs.chars.as_mut().unwrap()[SYSTEM] = 0;
    let sealed = open.seal(&inputs);
    assert_eq!(sealed.system_chars, 300);
    assert!(matches!(sealed.outcome, Outcome::Group([90, ..])));
    // Two differing logged copies.
    let (mut open, inputs) = passing();
    open.logged_copies = u8::MAX;
    assert_eq!(
        open.seal(&inputs).outcome,
        Outcome::Reason(Reason::SystemMismatch)
    );
}

#[test]
fn a_group_must_pass_the_server_checks_before_it_seals() {
    for change in 0..4 {
        let (mut open, mut inputs) = passing();
        match change {
            // tokens > 0 where chars are 0
            0 => inputs.chars.as_mut().unwrap()[PROMPT] = 0,
            // tokens above 3x chars
            1 => open.parts[OTHER] = 181,
            // sum above the first-turn total
            2 => open.parts[INSTRUCTIONS] = 900,
            // chars not measurable
            _ => inputs.chars = None,
        }
        assert_eq!(
            open.seal(&inputs).outcome,
            Outcome::Reason(Reason::InputNotSupported),
            "change {change}"
        );
    }
}

#[test]
fn metadata_system_is_tested_only_for_0_162_to_0_169() {
    for (version, tested) in [
        ("0.162.0", true),
        ("0.169.12", true),
        ("0.161.9", false),
        ("0.170.0", false),
        ("0.165.0-alpha.1", false),
        ("0.165", false),
        ("1.162.0", false),
        ("", false),
    ] {
        assert_eq!(metadata_system_tested(version), tested, "{version}");
    }
}

fn round_trip(tokens: CodexStartTokens) {
    let header = Enc::count_write(usize::MAX, |e| tokens.put_header(e)).unwrap();
    let state = Enc::count_write(usize::MAX, |e| tokens.put_state(e)).unwrap();
    let seal = header[0];
    let breakdown = (header[2] == 1).then(|| {
        let mut d = Dec::new(&header[3..]);
        let breakdown = Breakdown {
            uncached_input: u64::take(&mut d).unwrap(),
            cache_read: u64::take(&mut d).unwrap(),
        };
        assert_eq!(<Option<u64> as Durable>::take(&mut d).unwrap(), None);
        assert_eq!(<Option<u64> as Durable>::take(&mut d).unwrap(), None);
        d.finish().unwrap();
        breakdown
    });
    assert_eq!(
        CodexStartTokens::take_state(seal, breakdown, &state),
        Ok(tokens)
    );
}

#[test]
fn every_stored_kind_round_trips() {
    let (open, inputs) = passing();
    round_trip(CodexStartTokens::Open(open));
    round_trip(CodexStartTokens::Open(Provisional {
        meter_failed: true,
        counting: false,
        ..open
    }));
    round_trip(CodexStartTokens::Sealed(open.seal(&inputs)));
    let mut unproven = open;
    unproven.pairing.fenced = true;
    round_trip(CodexStartTokens::Sealed(unproven.seal(&inputs)));
}

#[test]
fn the_header_matches_the_floor_readers_rules() {
    let (open, inputs) = passing();
    let header =
        |tokens: CodexStartTokens| Enc::count_write(usize::MAX, |e| tokens.put_header(e)).unwrap();
    assert_eq!(header(CodexStartTokens::Open(open)), vec![0, 0, 0]);
    assert_eq!(
        &header(CodexStartTokens::Sealed(open.seal(&inputs)))[..3],
        &[1, 1, 1]
    );
    let mut unproven = open;
    unproven.pairing.fenced = true;
    assert_eq!(
        header(CodexStartTokens::Sealed(unproven.seal(&inputs))),
        vec![1, 2, 0]
    );
}

// Frozen layout-1 writer from commit cea9a6d.
mod previous_writer {
    use super::*;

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

    fn put_parts(e: &mut Enc<'_>, parts: &[u64; TOKEN_PARTS]) -> Result<(), Refuse> {
        parts.iter().try_for_each(|part| e.varint(*part))
    }

    fn put_proof(e: &mut Enc<'_>, proof: &OpeningProof) -> Result<(), Refuse> {
        e.raw(&proof.response)?;
        e.varint(proof.first_turn)?;
        put_parts(e, &proof.chars)?;
        proof.blocks.put(e)?;
        e.raw(&[proof.route])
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

    fn put_header(tokens: CodexStartTokens, e: &mut Enc<'_>) -> Result<(), Refuse> {
        let (seal, request1, breakdown) = match tokens {
            CodexStartTokens::Open(_) => (0u8, 0u8, None),
            CodexStartTokens::Sealed(sealed) => match sealed.breakdown {
                Some(breakdown) => (1, 1, Some(breakdown)),
                None => (1, 2, None),
            },
            CodexStartTokens::Unknown
            | CodexStartTokens::RestoredV1
            | CodexStartTokens::Seeded(_) => {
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

    fn put_state(tokens: CodexStartTokens, e: &mut Enc<'_>) -> Result<(), Refuse> {
        match tokens {
            CodexStartTokens::Open(open) => {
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
                if let Some(NativeHalf {
                    input,
                    cached,
                    response,
                }) = pairing.native
                {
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
            CodexStartTokens::Sealed(sealed) => {
                put_outcome(e, &sealed.outcome)?;
                put_proof(e, &sealed.proof)?;
                sealed.system_chars.put(e)?;
                e.raw(&[sealed.system_source as u8])
            }
            CodexStartTokens::Unknown
            | CodexStartTokens::RestoredV1
            | CodexStartTokens::Seeded(_) => Err(Refuse::NonEmpty("CodexStartTokens.unstored")),
        }
    }

    pub(super) fn extension(tokens: CodexStartTokens) -> Vec<u8> {
        Enc::count_write(usize::MAX, |e| {
            e.varint(1)?;
            put_header(tokens, e)?;
            let state = Enc::count_write(usize::MAX, |e| put_state(tokens, e))?;
            e.len_prefixed(&state)
        })
        .unwrap()
    }
}

fn layout_one_token_states() -> [CodexStartTokens; 7] {
    let (open, inputs) = passing();
    let group = open.seal(&inputs);
    // Unknown originators still use the same stored reason discriminant.
    let mut populated = Provisional {
        reason: Some(Reason::OriginatorGated),
        counting: false,
        meter_failed: true,
        route: 2,
        parts: [0, 1, 127, 128, 256, 5, 10_000],
        blocks: 0xf123_4567_89ab_cdef,
        metadata: Some(text(7, 400, 0)),
        logged: Some(text(9, 0, 500)),
        logged_copies: u8::MAX,
        model: Some(0),
        ..open
    };
    populated.pairing.fenced = true;
    populated.pairing.turn = Some(0);
    populated.pairing.native.as_mut().unwrap().response = std::array::from_fn(|i| (i * 7) as u8);
    let reason = Sealed {
        outcome: Outcome::Reason(Reason::OriginatorGated),
        system_source: SystemSource::Metadata,
        ..group
    };
    [
        CodexStartTokens::Open(Provisional::default()),
        CodexStartTokens::Open(populated),
        CodexStartTokens::Open(Provisional {
            prior: Prior::V1(513),
            ..populated
        }),
        CodexStartTokens::Open(Provisional {
            prior: Prior::Sealed(group.proof, group.outcome),
            ..populated
        }),
        CodexStartTokens::Sealed(group),
        CodexStartTokens::Sealed(reason),
        CodexStartTokens::Sealed(Sealed {
            breakdown: None,
            outcome: Outcome::Reason(Reason::Request1Unproven),
            proof: OpeningProof::default(),
            ..reason
        }),
    ]
}

fn stored_extension(start: &SessionStartState) -> Vec<u8> {
    Enc::count_write(usize::MAX, |e| start.put_sealed_codex_start(e)).unwrap()
}

/// [format] The layout-1 writer and reader agree with the previous writer's bytes.
#[test]
fn previous_writer_layout_one_token_states_decode_and_reencode_byte_identically() {
    for tokens in layout_one_token_states() {
        let extension = previous_writer::extension(tokens);
        let expected = Enc::count_write(usize::MAX, |e| e.len_prefixed(&extension)).unwrap();
        let mut start = SessionStartState::default();
        start.set_codex_tokens_for_test(tokens);
        assert_eq!(stored_extension(&start), expected, "{tokens:?}");
        let mut restored = SessionStartState::default();
        restored.take_codex_prelude_extension(&extension).unwrap();
        assert_eq!(restored.codex_tokens_for_test(), tokens);
        assert_eq!(stored_extension(&restored), expected, "{tokens:?}");
    }
}

// Frozen reader from v0.1.268 crates/ottto-service/src/snapshots/session_start.rs:868–900.
fn floor_extension(extension: &[u8]) -> Result<(u64, u8, u8, Option<SealedCodexStart>), Corrupt> {
    let mut d = Dec::new(extension);
    let layout = d.varint()?;
    let (seal, request1) = (d.raw(1)?[0], d.raw(1)?[0]);
    if layout == 0 || !matches!((seal, request1), (0, 0) | (1, 1) | (1, 2)) {
        return Err(Corrupt);
    }
    let first_request = if bool::take(&mut d)? {
        Some(FirstRequestParts {
            uncached_input: Durable::take(&mut d)?,
            cache_read: Durable::take(&mut d)?,
            cache_write_5m: Durable::take(&mut d)?,
            cache_write_1h: Durable::take(&mut d)?,
        })
    } else {
        None
    };
    if first_request.is_some() != (request1 == 1) {
        return Err(Corrupt);
    }
    if layout == 1 {
        d.len_prefixed()?;
        d.finish()?;
    }
    let kept = (seal == 1).then(|| SealedCodexStart {
        extension: extension.to_vec(),
        first_request,
    });
    Ok((layout, seal, request1, kept))
}

/// [format] The published reader keeps sealed bytes and drops provisional extensions.
#[test]
fn layout_one_token_states_pass_the_v0_1_268_reader() {
    for tokens in layout_one_token_states() {
        let mut start = SessionStartState::default();
        start.set_codex_tokens_for_test(tokens);
        let bytes = stored_extension(&start);
        let mut d = Dec::new(&bytes);
        let extension = d.len_prefixed().unwrap();
        d.finish().unwrap();
        let expected = match tokens {
            CodexStartTokens::Open(_) => (1, 0, 0, None),
            CodexStartTokens::Sealed(sealed) => {
                let first_request = sealed.breakdown.map(|breakdown| FirstRequestParts {
                    uncached_input: breakdown.uncached_input,
                    cache_read: breakdown.cache_read,
                    cache_write_5m: None,
                    cache_write_1h: None,
                });
                (
                    1,
                    1,
                    if first_request.is_some() { 1 } else { 2 },
                    Some(SealedCodexStart {
                        extension: extension.to_vec(),
                        first_request,
                    }),
                )
            }
            other => panic!("unexpected stored state: {other:?}"),
        };
        assert_eq!(floor_extension(extension), Ok(expected), "{tokens:?}");
    }
}

#[test]
fn a_state_that_disagrees_with_its_header_is_corrupt() {
    let (open, inputs) = passing();
    let sealed = CodexStartTokens::Sealed(open.seal(&inputs));
    let state = Enc::count_write(usize::MAX, |e| sealed.put_state(e)).unwrap();
    // A group with no Breakdown, an open state under a sealed header, trailing bytes.
    assert_eq!(CodexStartTokens::take_state(1, None, &state), Err(Corrupt));
    let open_state =
        Enc::count_write(usize::MAX, |e| CodexStartTokens::Open(open).put_state(e)).unwrap();
    assert_eq!(
        CodexStartTokens::take_state(1, None, &open_state),
        Err(Corrupt)
    );
    let mut longer = open_state.clone();
    longer.push(0);
    assert_eq!(CodexStartTokens::take_state(0, None, &longer), Err(Corrupt));
    // The counting/meter flag byte (after the kind and reason bytes) holds
    // two bits; any more is corrupt.
    let mut flags = open_state.clone();
    assert_eq!(flags[2], 1, "counting, no meter failure");
    flags[2] = 3;
    assert!(CodexStartTokens::take_state(0, None, &flags).is_ok());
    flags[2] = 4;
    assert_eq!(CodexStartTokens::take_state(0, None, &flags), Err(Corrupt));

    let empty = previous_writer::extension(CodexStartTokens::Open(Provisional::default()));
    assert_eq!(empty, [&[1, 0, 0, 0, 23][..], &[0; 23][..]].concat());
    let mut start = SessionStartState::default();
    for (offset, byte) in [(0, 3), (1, 127), (3, 2), (4, 3), (6, 2), (22, 3)] {
        let mut extension = empty.clone();
        extension[5 + offset] = byte;
        assert_eq!(start.take_codex_prelude_extension(&extension), Err(Corrupt));
    }
    let mut long_tag = empty.clone();
    long_tag[4] += 1;
    // The metadata option takes a raw discriminator, so an overlong zero is invalid.
    long_tag[20] = 0x80;
    long_tag.insert(21, 0);
    assert_eq!(start.take_codex_prelude_extension(&long_tag), Err(Corrupt));

    let mut short_state = empty.clone();
    short_state[4] += 1;
    let mut trailing = empty;
    trailing.push(0);
    for extension in [short_state, trailing] {
        assert_eq!(start.take_codex_prelude_extension(&extension), Err(Corrupt));
    }
}

#[test]
fn a_meter_failure_re_sends_the_sealed_group_of_the_same_opening() {
    let (open, inputs) = passing();
    let sealed = open.seal(&inputs);
    let mut again = open;
    again.prior = Prior::Sealed(sealed.proof, sealed.outcome);
    again.meter_failed = true;
    assert_eq!(again.seal(&inputs).outcome, sealed.outcome);
    // A different opening is a new start: the failure stands.
    let mut other = sealed.proof;
    other.first_turn += 1;
    again.prior = Prior::Sealed(other, sealed.outcome);
    assert_eq!(
        again.seal(&inputs).outcome,
        Outcome::Reason(Reason::MeterUnavailable)
    );
    // No sealed group on record: the failure stands.
    again.prior = Prior::None;
    assert_eq!(
        again.seal(&inputs).outcome,
        Outcome::Reason(Reason::MeterUnavailable)
    );
}
