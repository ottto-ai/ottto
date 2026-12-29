//! Per-folder Claude settings and T3 Code idle compaction in the inventory body.

use super::*;
use crate::snapshots::{
    claude_settings_chain, load_claude_settings_defaults, ClaudeConfigDefaultsOutcome,
    ClaudeSettingsScope,
};

const ENV_SOURCE: &str = "claude_code.settings.env.CLAUDE_CODE_AUTO_COMPACT_WINDOW";

/// Creates `dir` with `files` (name, text) in it.
fn folder(dir: &Path, files: &[(&str, &str)]) {
    fs::create_dir_all(dir).unwrap();
    for (name, text) in files {
        fs::write(dir.join(name), text).unwrap();
    }
}

/// The body for `specs` with the settings read, and one proven owner pair on
/// the first two folders.
pub(super) fn inventory(tree: &Tree, specs: &[RootSpec], names_on: bool) -> Inventory {
    let managed = tree.base.join("managed.json");
    let scan = scan::scan(specs, &tree.home, &LIMITS, &managed, names_on, true, false);
    let salt = store_salt(&LOCAL_SALT);
    let keys: Vec<String> = scan
        .stores
        .iter()
        .map(|store| salted_store_id(&salt, &store.canonical_dir))
        .collect();
    let bindings = vec![None; keys.len()];
    let mut pairs = vec![None; specs.len()];
    pairs[0] = Some(owner("fixture-account"));
    pairs[1] = pairs[0].clone();
    build_body(
        specs,
        scan,
        &keys,
        &bindings,
        &pairs,
        names_on,
        "machine-a",
        "2026-12-07T10:00:00Z",
    )
    .unwrap()
}

/// [privacy] The entire change to the body is one sorted list, even with
/// names withheld and the per-folder settings hint off.
#[test]
fn t3_idle_modes_are_the_only_t3_data_in_the_inventory() {
    for names_on in [true, false] {
        let tree = Tree::new("t3-idle");
        populated(&tree);
        let specs = [spec("default", RootKind::Default, &tree.default_root())];
        let on = hint(names_on, true);
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let upload = |now| {
            let (outcome, request) = pass_once(&tree, &on, &specs, no_cwds(), now, true);
            assert_eq!(outcome.status, "uploaded");
            let mut body = request.unwrap();
            body.as_object_mut().unwrap().remove("scanned_at");
            body
        };
        let baseline = upload(t0);
        assert_eq!(baseline.get("t3_idle_compaction"), None);
        let dir = tree.home.join(".t3/userdata");
        let settings = json!({"providerInstances": {
            "work": {"driver": "claudeAgent", "displayName": "Example",
                     "config": {"homePath": "~/work", "autoCompactWindow": "300000",
                                "idleCompaction": "beforeCacheExpires"}},
            "second": {"driver": "claudeAgent", "config": {"idleCompaction": "off"}},
            "third": {"driver": "claudeAgent"}
        }});
        folder(&dir, &[("settings.json", &settings.to_string())]);
        let mut expected = baseline.clone();
        expected["t3_idle_compaction"] = json!(["before_cache_expires", "off", "on_return"]);
        assert_eq!(upload(t0 + 7 * HOUR), expected);

        folder(
            &dir,
            &[("settings.json", r#"{"idleCompaction":"unknown"}"#)],
        );
        assert_eq!(upload(t0 + 14 * HOUR), baseline);

        // An oversized settings file is left unread; the rest is still sent.
        folder(&dir, &[("settings.json", r#"{"idleCompaction":"off"}"#)]);
        let mut off = baseline.clone();
        off["t3_idle_compaction"] = json!(["off"]);
        assert_eq!(upload(t0 + 21 * HOUR), off);
        let large = json!({"idleCompaction": "off", "pad": "a".repeat(300 * 1024)});
        folder(&dir, &[("settings.json", &large.to_string())]);
        assert_eq!(upload(t0 + 28 * HOUR), baseline);
    }
}

/// [behaviour] Each read folder sends the settings its own chain applies,
/// by the status upload's rule: the default folder's 400k window, a slot's
/// 300k env window and an unset slot's nulls, each with the managed switch,
/// also when two folders share one login. A folder with a malformed or
/// dangling settings file, or one that is skipped, sends none, and a
/// malformed managed file leaves every folder unmeasured. A model key the
/// status upload drops and other env entries are never sent, names on or off.
#[test]
fn each_folder_sends_its_own_auto_compact_settings() {
    use std::os::unix::fs::symlink;
    let tree = Tree::new("auto-compact");
    let slots = tree.home.join("slots");
    folder(
        &tree.default_root(),
        &[(
            "settings.json",
            r#"{"autoCompactWindow": 400000, "modelSettings": {"claude-opus-5-5": {"autoCompactWindow": 500000}, "sk-synthetic-model": {"autoCompactWindow": 450000}}}"#,
        )],
    );
    folder(
        &slots.join("env"),
        &[(
            "settings.json",
            r#"{"fastMode":true, "fastModePerSessionOptIn":true, "idleCompaction":true,
                "env": {"CLAUDE_CODE_AUTO_COMPACT_WINDOW": "300000", "SYNTHETIC_TOKEN": "sentinel-env-value"}}"#,
        )],
    );
    folder(&slots.join("unset"), &[("settings.json", "{}")]);
    folder(&slots.join("malformed"), &[("settings.local.json", "{")]);
    for (slot, file) in [
        ("dangling", "settings.local.json"),
        ("user", "settings.json"),
    ] {
        folder(&slots.join(slot), &[]);
        symlink(tree.base.join("gone.json"), slots.join(slot).join(file)).unwrap();
    }
    folder(
        &slots.join("skipped"),
        &[
            ("settings.json", r#"{"autoCompactWindow": 400000}"#),
            ("projects", "not a folder"),
        ],
    );
    let managed = tree.base.join("managed.json");
    fs::write(
        &managed,
        r#"{"autoCompactEnabled": false, "idleCompaction": false}"#,
    )
    .unwrap();
    let mut specs = vec![spec("default", RootKind::Default, &tree.default_root())];
    for (index, name) in ["env", "unset", "malformed", "dangling", "skipped", "user"]
        .into_iter()
        .enumerate()
    {
        let id = format!("claude_slot_{index:032x}");
        specs.push(spec(&id, RootKind::OtttoSlot, &slots.join(name)));
    }
    let row = |window: Option<u64>, by_model: &[(&str, u64)], source: Option<&str>| {
        Some(AutoCompactRow {
            window_tokens: window,
            window_tokens_by_model: by_model
                .iter()
                .map(|(model, tokens)| (model.to_string(), *tokens))
                .collect(),
            enabled: Some(false),
            source: source.map(str::to_string),
        })
    };
    let expected = vec![
        row(
            Some(400_000),
            &[("claude-opus-5-5", 500_000)],
            Some("claude_code.settings.autoCompactWindow"),
        ),
        row(Some(300_000), &[], Some(ENV_SOURCE)),
        row(None, &[], None),
        None,
        None,
        None,
        None,
    ];
    for names_on in [true, false] {
        let body = inventory(&tree, &specs, names_on);
        let rows: Vec<Option<AutoCompactRow>> = body
            .config_roots
            .iter()
            .map(|row| row.auto_compact.clone())
            .collect();
        assert_eq!(rows, expected, "names_on={names_on}");
        assert_eq!(body.coverage.skipped.len(), 1);
        assert_eq!(body.coverage.skipped[0].root_id, specs[5].root_id);
        assert!(body.config_roots[0].account_identifier_hash.is_some());
        assert_eq!(
            body.config_roots[0].account_identifier_hash,
            body.config_roots[1].account_identifier_hash
        );
        let wire = serde_json::to_value(&body).unwrap();
        assert_eq!(
            wire["config_roots"][1]["auto_compact"],
            json!({"window_tokens": 300000, "enabled": false, "source": ENV_SOURCE})
        );
        assert_eq!(
            wire["config_roots"][2]["auto_compact"],
            json!({"window_tokens": null, "enabled": false, "source": null})
        );
        let env = &wire["config_roots"][1]["runtime_defaults"];
        assert_eq!(env["fast_mode_enabled"], false);
        assert_eq!(env["idle_compaction_enabled"], false);
        for row in &wire["config_roots"].as_array().unwrap()[3..] {
            assert_eq!(row.get("auto_compact"), None);
            assert_eq!(row.get("runtime_defaults"), None);
        }
        let printed = format!("{wire} {body:?}");
        for text in ["sentinel", "sk-synthetic", "SYNTHETIC_TOKEN"] {
            assert!(!printed.contains(text), "{text}");
        }
    }

    // The status upload's reader gives the same settings for the same files.
    for (spec, expected) in specs.iter().zip(&expected).take(3) {
        let chain = claude_settings_chain(&spec.dir, &managed);
        let scopes: Vec<ClaudeSettingsScope<'_>> = chain
            .iter()
            .map(|(label, path)| ClaudeSettingsScope {
                label,
                path: path.as_path(),
            })
            .collect();
        let ClaudeConfigDefaultsOutcome::Configured(status) =
            load_claude_settings_defaults(&scopes)
        else {
            panic!("{} is readable", spec.root_id);
        };
        let status = AutoCompactRow {
            window_tokens: status.auto_compact_tokens,
            window_tokens_by_model: status
                .auto_compact_tokens_by_model
                .clone()
                .into_iter()
                .filter(|(model, _)| ottto_protocol::is_safe_backend_text(model))
                .collect(),
            enabled: status.auto_compact_enabled,
            source: status.selector_sources.get("auto_compact_tokens").cloned(),
        };
        assert_eq!(Some(status), *expected, "{}", spec.root_id);
    }

    fs::write(&managed, "{").unwrap();
    let body = inventory(&tree, &specs, true);
    assert!(body
        .config_roots
        .iter()
        .all(|row| row.auto_compact.is_none() && row.runtime_defaults.is_none()));
}

/// [behaviour] Folders sharing a login keep their own defaults. Both names
/// settings filter model and effort text, including both sides of the map.
/// Empty and missing files both leave every setting null.
#[test]
fn each_folder_sends_its_own_safe_runtime_defaults() {
    let tree = Tree::new("runtime-defaults");
    let unsafe_slot = tree.home.join("unsafe");
    let hidden = tree.home.join("hidden");
    let empty = tree.home.join("empty");
    let missing = tree.home.join("missing");
    let settings = r#"{
        "model": "claude-opus-5-5", "fastMode": true, "idleCompaction": false,
        "modelSettings": {
            "claude-opus-5-5": {"effortLevel": "high"},
            "sk-synthetic-key": {"effortLevel": "low"},
            "sonnet": {"effortLevel": "sk-synthetic-value"}
        }
    }"#;
    let local = r#"{"precomputeCompactionEnabled":true}"#;
    folder(
        &tree.default_root(),
        &[("settings.json", settings), ("settings.local.json", local)],
    );
    let unsafe_text = r#"{
        "model":"sk-synthetic-model", "effortLevel":"sk-synthetic-effort",
        "modelSettings":{"sonnet":{"effortLevel":"sk-synthetic-value"}}
    }"#;
    folder(&unsafe_slot, &[("settings.local.json", unsafe_text)]);
    let hidden_model = r#"{"model":"sk-synthetic-model","effortLevel":"high"}"#;
    folder(&hidden, &[("settings.local.json", hidden_model)]);
    folder(&empty, &[("settings.json", "{}")]);
    folder(&missing, &[]);
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::OtttoSlot, &unsafe_slot),
        spec(SLOT_B, RootKind::OtttoSlot, &empty),
        spec("custom", RootKind::CustomEnv, &missing),
        spec(
            "claude_slot_11111111111111111111111111111111",
            RootKind::OtttoSlot,
            &hidden,
        ),
    ];
    let without_model = |effort: Option<&str>| {
        json!({
            "model": null, "reasoning_effort": effort, "fast_mode_enabled": null,
            "idle_compaction_enabled": null, "precompute_compaction_enabled": null,
        })
    };
    let expected = [
        json!({
            "model": "claude-opus-5-5", "reasoning_effort": "high",
            "reasoning_effort_by_model": {"claude-opus-5-5": "high"},
            "fast_mode_enabled": true, "idle_compaction_enabled": false,
            "precompute_compaction_enabled": true,
        }),
        without_model(None),
        without_model(None),
        without_model(None),
        without_model(Some("high")),
    ];
    for names_on in [true, false] {
        let body = inventory(&tree, &specs, names_on);
        let wire = serde_json::to_value(&body).unwrap();
        for (index, defaults) in expected.iter().enumerate() {
            let row = &wire["config_roots"][index];
            assert_eq!(&row["runtime_defaults"], defaults, "folder {index}");
            assert_eq!(
                row["auto_compact"],
                json!({"window_tokens": null, "enabled": null, "source": null})
            );
        }
        assert!(!format!("{wire} {body:?}").contains("sk-synthetic"));
    }
}

/// [behaviour] The inventory keeps every effort and reports only saved Fast
/// settings. Agent status still limits its map and includes the Fast default.
#[test]
fn inventory_and_status_keep_their_own_reporting_rules() {
    let tree = Tree::new("effort-map");
    let root = tree.default_root();
    let empty = tree.home.join("empty");
    let mut settings = json!({});
    for n in 0..17 {
        settings["modelSettings"][format!("model-{n}")]["effortLevel"] = json!("high");
    }
    folder(&root, &[("settings.json", &settings.to_string())]);
    folder(&empty, &[("settings.json", "{}")]);
    let specs = [
        spec("default", RootKind::Default, &root),
        spec(SLOT_A, RootKind::OtttoSlot, &empty),
    ];
    let body = inventory(&tree, &specs, false);
    for (index, (inventory_count, status_count)) in [(17, 16), (0, 0)].into_iter().enumerate() {
        let defaults = body.config_roots[index].runtime_defaults.as_ref().unwrap();
        assert_eq!(defaults.reasoning_effort_by_model.len(), inventory_count);
        assert_eq!(defaults.fast_mode_enabled, None);
        let user = specs[index].dir.join("settings.json");
        let ClaudeConfigDefaultsOutcome::Configured(status) =
            load_claude_settings_defaults(&[ClaudeSettingsScope {
                label: "claude_code.settings",
                path: &user,
            }])
        else {
            panic!("readable settings")
        };
        assert_eq!(status.reasoning_effort_by_model.len(), status_count);
        assert_eq!(status.fast_mode_enabled, Some(false));
    }
}

/// [behaviour] `last_session_day` is the UTC day of the newest project
/// folder change, read only with the hint on: a file entry does not count,
/// a root with an empty or no `projects/` sends none, and the stat changes
/// which stores are read in no way.
#[test]
fn last_session_day_is_the_newest_project_folder_day() {
    let tree = Tree::new("auto-compact-last-session");
    let projects = tree.default_root().join("projects");
    note(&tree.store(&tree.default_root(), "-b"), "a.md", "name: a");
    fs::create_dir_all(projects.join("-a")).unwrap();
    fs::write(projects.join("notes.txt"), "not a project").unwrap();
    fs::create_dir_all(tree.home.join("empty").join("projects")).unwrap();
    fs::create_dir_all(tree.home.join("none")).unwrap();
    for (entry, secs) in [
        ("-a", 1_796_119_200),
        ("-b", 1_796_340_600),
        ("notes.txt", 1_796_774_400),
    ] {
        fs::File::open(projects.join(entry))
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }
    let specs = [
        spec("default", RootKind::Default, &tree.default_root()),
        spec(SLOT_A, RootKind::OtttoSlot, &tree.home.join("empty")),
        spec(SLOT_B, RootKind::OtttoSlot, &tree.home.join("none")),
    ];
    let on = inventory(&tree, &specs, false);
    let days: Vec<Option<&str>> = on
        .config_roots
        .iter()
        .map(|row| row.last_session_day.as_deref())
        .collect();
    assert_eq!(days, [Some("2026-12-03"), None, None]);
    let off = body_of(&tree, &specs, false);
    assert!(off
        .config_roots
        .iter()
        .all(|row| row.last_session_day.is_none()));
    assert_eq!(on.stores, off.stores);
}

/// [behaviour] Turning the hint on changes the body and its digest, so the
/// next eligible pass posts the settings with no new trigger.
#[test]
fn turning_the_hint_on_posts_on_the_next_eligible_pass() {
    let tree = Tree::new("auto-compact-flip");
    populated(&tree);
    fs::write(
        tree.default_root().join("settings.json"),
        r#"{"autoCompactWindow": 400000}"#,
    )
    .unwrap();
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let digest = || Record::load(&record_path(&tree.support)).body_sha256;
    let (outcome, request) = pass_once(&tree, &hint(true, true), &specs, BTreeMap::new(), t0, true);
    assert_eq!(outcome.status, "uploaded");
    let request = request.unwrap();
    let row = &request["config_roots"][0];
    assert_eq!(row.get("auto_compact"), None);
    assert_eq!(row.get("runtime_defaults"), None);
    assert_eq!(row.get("last_session_day"), None);
    let before = digest();
    let on = hint_extra(
        true,
        true,
        json!({"agent_memory_inventory_auto_compact": true}),
    );
    let (outcome, request) = pass_once(&tree, &on, &specs, BTreeMap::new(), t0 + 7 * HOUR, true);
    assert_eq!(outcome.status, "uploaded");
    let request = request.unwrap();
    let row = &request["config_roots"][0];
    assert_eq!(row["auto_compact"]["window_tokens"], 400000);
    assert!(row["last_session_day"].is_string());
    assert!(row["runtime_defaults"].is_object());
    assert_ne!(digest(), before);
}

/// [behaviour] The settings ride only while the hint sends exactly `true`;
/// any other value leaves them out, and the rest of the hint still holds.
#[test]
fn only_an_explicit_hint_sends_auto_compact_settings() {
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    for (index, (flag, sent)) in [
        (None, false),
        (Some(json!(false)), false),
        (Some(json!(null)), false),
        (Some(json!("true")), false),
        (Some(json!(true)), true),
    ]
    .into_iter()
    .enumerate()
    {
        let tree = Tree::new(&format!("auto-compact-gate-{index}"));
        populated(&tree);
        fs::write(
            tree.default_root().join("settings.json"),
            r#"{"autoCompactWindow": 400000}"#,
        )
        .unwrap();
        let extra = flag.clone().map_or_else(
            || json!({}),
            |flag| json!({"agent_memory_inventory_auto_compact": flag}),
        );
        let hint = hint_extra(true, true, extra);
        assert_eq!(hint.agent_memory_inventory_auto_compact, sent, "{flag:?}");
        let specs = [spec("default", RootKind::Default, &tree.default_root())];
        let (outcome, request) = pass_once(&tree, &hint, &specs, BTreeMap::new(), t0, true);
        assert_eq!(outcome.status, "uploaded", "{flag:?}");
        let request = request.unwrap();
        let row = &request["config_roots"][0];
        assert_eq!(row.get("last_session_day").is_some(), sent, "{flag:?}");
        assert_eq!(row.get("runtime_defaults").is_some(), sent, "{flag:?}");
        assert_eq!(
            row.get("auto_compact").cloned(),
            sent.then(|| json!({
                "window_tokens": 400000,
                "enabled": null,
                "source": "claude_code.settings.autoCompactWindow",
            })),
            "{flag:?}"
        );
    }
}
