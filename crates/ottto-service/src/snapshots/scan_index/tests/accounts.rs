use crate::agent_status::CodexHomeBinding;
use crate::snapshots::tests::{manifest_index_entry, valid_v6_batch_request};
use crate::snapshots::*;

fn accounts(item: &SnapshotItem) -> Vec<&str> {
    item.model_usage
        .iter()
        .chain(
            item.usage_buckets
                .iter()
                .flat_map(|bucket| &bucket.model_usage),
        )
        .map(|row| row.account_identifier_hash.as_deref().unwrap_or("none"))
        .collect()
}

/// [money] Each item sees earlier owners in this batch. A refusal can clear
/// Codex placement or defer a Claude session without rewriting its usage.
#[test]
fn session_account_placement_before_upload_filtering() {
    use SnapshotSource::{ClaudeCode, Codex, Pi};

    struct Case<'a> {
        name: &'static str,
        source: SnapshotSource,
        homes: &'a [CodexHomeBinding],
        items: Vec<SnapshotItem>,
        saved: bool,
        // Per item, top-level rows followed by all bucket rows.
        rows: Vec<Vec<&'static str>>,
        owner: Option<(&'static str, Option<&'static str>)>,
        deferred: bool,
        counts: [u64; 9],
    }

    let home = |path: &str, account: &str| CodexHomeBinding {
        home: PathBuf::from(path),
        account_identifier_hash: account.into(),
        workspace_identifier_hash: format!("workspace-{account}"),
        auth_modified_at: UNIX_EPOCH + std::time::Duration::from_secs(1),
    };
    let homes = [home("/synthetic/a", "A"), home("/synthetic/b", "B")];
    let nested = [
        home("/synthetic/a", "A"),
        home("/synthetic/a/sessions/b", "B"),
    ];
    let mut base = ScanIndex::default();
    for (file, path) in [
        ("a", "/synthetic/a/sessions/a.jsonl"),
        ("b", "/synthetic/b/sessions/b.jsonl"),
        ("both", "/synthetic/a/sessions/b/sessions/c.jsonl"),
        ("neither", "/synthetic/c/sessions/d.jsonl"),
    ] {
        let mut entry = manifest_index_entry(None);
        entry.source_file_fingerprint = file.into();
        base.files.insert(path.to_string(), entry);
    }
    let item = |file: &str, account: &str, mode: Option<&str>| {
        let mut item = valid_v6_batch_request().snapshots.remove(0);
        item.source_session_id = "session".into();
        item.source_file_fingerprint = Some(file.into());
        let row = &mut item.model_usage[0];
        row.account_identifier_hash = Some(account.into());
        row.auth_mode = mode.map(str::to_owned);
        item.usage_buckets[0].model_usage[0] = row.clone();
        item
    };
    let oauth = Some("oauth");
    let mut early = item("a", "other", oauth);
    early.source_started_at = Some("1970-01-01T00:00:00Z".into());
    let mut mixed_modes = item("a", "other", oauth);
    mixed_modes.usage_buckets[0].model_usage[0].auth_mode = None;
    let mut mixed_body = item("a", "A", oauth);
    mixed_body.provenance.collector = claude_request_accounts::MIXED.into();
    mixed_body
        .model_usage
        .push(item("b", "B", oauth).model_usage.remove(0));
    mixed_body.usage_buckets[0].model_usage = mixed_body.model_usage.clone();

    let owner_a = Some(("A", Some("workspace-A")));
    let unbound = Case {
        name: "neither home",
        source: Codex,
        homes: &homes,
        items: vec![item("neither", "other", oauth)],
        saved: false,
        rows: vec![vec!["other", "other"]],
        owner: None,
        deferred: false,
        counts: [0; 9],
    };
    let key = sha256_hex(&["session_owner:v1", "machine", "session"]);
    for mut case in [
        Case {
            name: "first session owner wins across homes",
            items: vec![item("b", "other", oauth), item("a", "A", oauth)],
            rows: vec![vec!["B", "B"], vec!["B", "B"]],
            owner: Some(("B", Some("workspace-B"))),
            ..unbound
        },
        Case {
            name: "conflicting Claude logins",
            source: ClaudeCode,
            items: vec![item("a", "A", oauth), item("b", "B", oauth)],
            rows: vec![vec!["A", "A"], vec!["B", "B"]],
            owner: Some(("A", None)),
            deferred: true,
            ..unbound
        },
        Case {
            name: "API key and mixed modes with a saved owner",
            items: vec![item("a", "other", Some("api_key")), mixed_modes],
            saved: true,
            rows: vec![vec!["none", "none"], vec!["none", "none"]],
            owner: owner_a,
            ..unbound
        },
        Case {
            name: "no mode or creator pair in a known home",
            items: vec![item("a", "other", None)],
            rows: vec![vec!["none", "none"]],
            counts: [0, 0, 0, 0, 0, 0, 1, 0, 0],
            ..unbound
        },
        Case {
            name: "both homes",
            homes: &nested,
            items: vec![item("both", "other", oauth)],
            rows: vec![vec!["other", "other"]],
            ..unbound
        },
        Case {
            name: "session predates login",
            items: vec![early],
            rows: vec![vec!["other", "other"]],
            ..unbound
        },
        Case {
            name: "mixed Claude body without permission",
            source: ClaudeCode,
            items: vec![mixed_body],
            saved: true,
            rows: vec![vec!["A", "B", "A", "B"]],
            owner: owner_a,
            deferred: true,
            ..unbound
        },
        Case {
            name: "Pi ignores saved owner",
            source: Pi,
            items: vec![item("a", "B", oauth)],
            saved: true,
            rows: vec![vec!["B", "B"]],
            owner: owner_a,
            ..unbound
        },
        unbound,
    ] {
        let mut index = base.clone();
        if case.saved {
            index.session_account_bindings.insert(
                key.clone(),
                SessionAccountBinding {
                    account_identifier_hash: "A".into(),
                    workspace_identifier_hash: Some("workspace-A".into()),
                },
            );
        }
        let mut counts = [0; 9];
        let deferred = index.bind_session_accounts_with_mixed(
            case.source,
            "machine",
            &mut case.items,
            case.homes,
            (&[], &mut counts),
            &Default::default(),
        );
        let name = case.name;
        let rows = case.items.iter().map(accounts).collect::<Vec<_>>();
        assert_eq!(rows, case.rows, "{name}");
        let owners = &index.session_account_bindings;
        assert_eq!(owners.len(), usize::from(case.owner.is_some()), "{name}");
        if let Some((account, workspace)) = case.owner {
            let owner = &owners[&key];
            assert_eq!(owner.account_identifier_hash, account, "{name}");
            assert_eq!(
                owner.workspace_identifier_hash.as_deref(),
                workspace,
                "{name}"
            );
        }
        let expected = BTreeSet::from_iter(case.deferred.then(|| "session".to_string()));
        assert_eq!(deferred, expected, "{name}");
        assert_eq!(counts, case.counts, "{name}");
    }
}

/// [money] An item naming another owner holds its Claude session for the whole
/// batch. A later item that matches the owner does not release it, and another
/// session is not held with it.
#[test]
fn claude_hold_survives_a_later_matching_item() {
    let mut items =
        [("held", "A"), ("held", "B"), ("held", "A"), ("other", "C")].map(|(session, account)| {
            let mut item = valid_v6_batch_request().snapshots.remove(0);
            item.source_session_id = session.into();
            let row = &mut item.model_usage[0];
            row.account_identifier_hash = Some(account.into());
            item.usage_buckets[0].model_usage[0] = row.clone();
            item
        });
    let mut index = ScanIndex::default();
    let held = index.bind_session_accounts(SnapshotSource::ClaudeCode, "machine", &mut items, &[]);
    assert_eq!(held, BTreeSet::from(["held".to_string()]));

    let owners = &index.session_account_bindings;
    assert_eq!(owners.len(), 2);
    for (session, account) in [("held", "A"), ("other", "C")] {
        let key = sha256_hex(&["session_owner:v1", "machine", session]);
        assert_eq!(owners[&key].account_identifier_hash, account, "{session}");
    }
}
