//! Which account the default Claude slot keeps after a pass that saved none.
use super::*;
use ottto_protocol::ClaudeConfigSlotRelationshipV1;

/// What `claude` then `/login` leaves in the default home, whose credential
/// file sits in `.claude` rather than beside `.claude.json`.
fn sign_in_default(which: (&str, &str)) {
    let home = home_dir();
    sign_in_slot_dir(&home, which);
    fs::create_dir_all(home.join(".claude")).expect("create default config dir");
    fs::rename(
        home.join(".credentials.json"),
        home.join(".claude/.credentials.json"),
    )
    .expect("move default credential");
}

fn pair(status: &ClaudeConfigSlotCollectionStatusV1) -> Option<(String, String)> {
    status
        .account_identifier_hash
        .clone()
        .zip(status.organization_identifier_hash.clone())
}

fn saved_default() -> ClaudeConfigSlotCollectionStatusV1 {
    read_persisted_claude_slot_collection_state()
        .slots
        .remove("default")
        .expect("saved default slot")
}

/// [regress] A default slot saved without an account (its login was missing)
/// adopts the account its next clean pass proves, and keeps it on later
/// passes. A registered slot for the same account stays the anchor, and the
/// account still uploads exactly one row.
#[test]
#[serial]
fn default_saved_without_an_account_keeps_the_next_proven_one() {
    for registered in [false, true] {
        let fixture = ClaudeBindingFixture::new(&format!("default-adopts-{registered}"));
        let max = ClaudeBindingFixture::hashes(MAX_20X);
        let slot_id = registered.then(|| {
            fixture.sign_in(MAX_20X);
            fixture.register()
        });
        fixture.collect();
        assert_eq!(pair(&saved_default()), None, "registered: {registered}");

        sign_in_default(MAX_20X);
        for pass in 1..=2 {
            let context = format!("registered: {registered}, clean pass {pass}");
            let snapshots = fixture.collect();
            let default = saved_default();
            assert_eq!(pair(&default), Some(max.clone()), "{context}");
            assert_eq!(
                default.relationship,
                registered.then_some(ClaudeConfigSlotRelationshipV1::ShadowedByAnchor),
                "{context}"
            );
            let rows = snapshots
                .iter()
                .filter(|snapshot| snapshot_binding(snapshot).as_ref() == Some(&max))
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), 1, "{context}: one row per account");
            assert_eq!(
                rows[0]
                    .account
                    .as_ref()
                    .and_then(|account| account.claude_anchor_durability),
                Some(if registered {
                    ClaudeAccountAnchorDurabilityV1::Anchored
                } else {
                    ClaudeAccountAnchorDurabilityV1::DefaultOnly
                }),
                "{context}"
            );
            if let Some(slot_id) = &slot_id {
                assert_eq!(
                    fixture.slot(slot_id).collection.relationship,
                    Some(ClaudeConfigSlotRelationshipV1::CanonicalAnchor),
                    "{context}"
                );
            }
        }
    }
}

/// [regress] The default login switches from A to B: the pass that sees the
/// switch keeps neither account, and the next clean pass adopts B.
#[test]
#[serial]
fn default_account_switch_is_adopted_on_the_next_clean_pass() {
    let fixture = ClaudeBindingFixture::new("default-switch");
    for (login, expected) in [
        (TEAM_PREMIUM, Some(TEAM_PREMIUM)),
        (MAX_20X, None),
        (MAX_20X, Some(MAX_20X)),
    ] {
        sign_in_default(login);
        fixture.collect();
        assert_eq!(
            pair(&saved_default()),
            expected.map(ClaudeBindingFixture::hashes)
        );
    }
}

/// The default login switches to the team account while the pass waits for
/// the limits of the account it already proved.
fn switch_login_then_respond(endpoint: &str) -> Result<Value, u16> {
    sign_in_default(TEAM_PREMIUM);
    respond_variant_unrecognized(endpoint)
}

/// [regress] With no saved account, the login changes from A to B after the
/// pass proved A and before its result is saved: A is not saved. The next
/// clean pass adopts B.
#[test]
#[serial]
fn default_login_changed_after_the_proof_saves_no_account() {
    let fixture = ClaudeBindingFixture::new("default-late-switch");
    let max = ClaudeBindingFixture::hashes(MAX_20X);
    fixture.collect();
    assert_eq!(pair(&saved_default()), None);

    sign_in_default(MAX_20X);
    // Without a stored reading the pass asks the provider, after its proof.
    fs::remove_file(claude_oauth_usage_cache_path(&max.0, &max.1)).expect("remove usage cache");
    let calls = || CLAUDE_OAUTH_PROVIDER_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    let before = calls();
    *CLAUDE_OAUTH_TEST_RESPONSE.lock().unwrap() = Some(switch_login_then_respond);
    fixture.collect();
    *CLAUDE_OAUTH_TEST_RESPONSE.lock().unwrap() = None;
    assert_eq!(calls(), before + 1, "the login changed inside the pass");
    assert!(
        claude_oauth_usage_cache_path(&max.0, &max.1).exists(),
        "the pass had proved the first account"
    );
    let default = saved_default();
    assert_eq!(pair(&default), None, "the first account is stale");
    assert_eq!(default.account_profile, None);
    assert_eq!(default.quota_snapshot, None);

    fixture.collect();
    assert_eq!(
        pair(&saved_default()),
        Some(ClaudeBindingFixture::hashes(TEAM_PREMIUM))
    );
}

/// [regress] With no saved account, a pass that does not prove the current
/// login's own account still saves none. It does not block the next clean
/// pass either, which keeps its whole status.
#[test]
#[serial]
fn default_without_a_saved_account_adopts_only_a_proven_one() {
    const AT: &str = "2026-08-12T10:00:00Z";
    let scratch_dir = crate::test_scratch::ScratchDir::new("ottto-claude-default-unproven");
    let _support_guard = EnvVarGuard::set_os(
        "OTTTO_LOCAL_PLATFORM_SUPPORT_DIR",
        scratch_dir.to_path_buf().into_os_string(),
    );
    let save = |status: &ClaudeConfigSlotCollectionStatusV1| {
        write_persisted_claude_slot_collection_state(&PersistedClaudeSlotCollectionStateV1 {
            schema_version: CLAUDE_CONFIG_SLOT_COLLECTION_STATE_SCHEMA_VERSION,
            slots: BTreeMap::from([("default".to_string(), status.clone())]),
            unresolved_accounts: Vec::new(),
            anchor_transitions: Vec::new(),
        })
        .expect("save default slot");
    };
    // Hash-shaped values: anything else never forms a binding, so it could
    // not show adoption.
    let (account_a, account_b, organization) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
    let login = |account: &str| Some((account.to_string(), organization.clone()));
    let proven = || fresh_slot_status(AT, &account_a, &organization, true, true, false);

    for (case, mut status, current) in [
        (
            "race",
            ClaudeSlotProbeFailure::ConcurrentMutation.status(AT),
            login(&account_a),
        ),
        (
            "failed read",
            ClaudeSlotProbeFailure::ProbeFailed.status(AT),
            login(&account_a),
        ),
        (
            "unproven token owner",
            ClaudeSlotProbeFailure::OwnerUnproven.status(AT),
            None,
        ),
        ("pair without a proven owner", proven(), None),
        ("pair of another login", proven(), login(&account_b)),
    ] {
        save(&ClaudeConfigSlotCollectionStatusV1::default());
        retain_verified_claude_binding("default", current, &mut status);
        assert_eq!(pair(&status), None, "{case}");
        assert_eq!(status.last_full_quota_read_at, None, "{case}");
        assert_ne!(
            status.state,
            ClaudeConfigSlotCollectionStateV1::ConcurrentMutation,
            "{case}: not a benign retry without a saved account"
        );

        save(&status);
        let mut clean = proven();
        retain_verified_claude_binding("default", login(&account_a), &mut clean);
        assert_eq!(clean, proven(), "{case}: then a clean pass");
    }
}
