//! Composition lane of the upload filter, checked on the captured POST body.
use super::super::aggregate::{FileKey, FileTotals};
use super::super::scope::Scope;
use super::super::upload::{ack_path, build_request, upload_scope, UploadOutcome};
use super::super::UPLOAD_TOP_FILES;
use super::*;
use crate::snapshots::SnapshotUploadPolicy;

const FILE: &str = "SENTINEL-FILE.md";

fn labels(on: bool) -> SnapshotUploadPolicy {
    SnapshotUploadPolicy {
        session_titles_enabled: on,
        workspace_labels_enabled: on,
        ..SnapshotUploadPolicy::default()
    }
}

fn scope_with_file() -> Scope {
    let mut scope = super::details::scope();
    let day = day_of(base_now().date());
    let key = FileKey {
        path: FILE.into(),
        kind: Kind::FilesRead,
        part: crate::composition_kinds::Part::FileTool,
    };
    let totals = FileTotals {
        events: 1,
        tokens: 40,
        last: Some(base_now().unix_timestamp()),
    };
    scope.agg.day_files.insert((day, key.clone()), totals);
    scope.agg.all_files.insert(key, totals);
    scope.agg.day_generation.insert(day, 1);
    scope.generation = 1;
    scope
}

#[test]
fn source_methodology_hashes_include_rendered_additions_and_codex_surfaces() {
    use super::super::upload::config_hash_v2;

    assert_eq!(
        config_hash_v2(Source::Claude.label()),
        "ef4066b1b98cd928a9616e1c5101828cd7cc40ad91cea9ababb18d72a659e22b"
    );
    assert_eq!(
        config_hash_v2(Source::Codex.label()),
        "7b33d84d946e1656842dcd8281f05c7dc3d9fdd6518060ca7becc26e6e9f5aaa"
    );
    assert_eq!(
        config_hash_v2("pi"),
        "06571f6086042ff99792e239eb44cbf781ccdb00781bb8eb122395b7e0d6e4cc"
    );
}

/// [safety] A scope keeps the names of the day it was first seen. That of a
/// home folder goes out as any home folder, with the ids of the scope.
#[test]
fn a_saved_scope_of_the_home_folder_goes_by_one_name() {
    let mut scope = scope_with_file();
    scope.info.identity.workspace_label = Some("alex".into());
    let other = super::details::payload(&scope, true, true);
    assert_eq!(other["workspace_label"], "alex");
    let home = ottto_core::session_launch::launch_user().unwrap().home;
    scope.info.workspace_path = home.to_str().unwrap().into();
    let label = json!(crate::upload_policy::owner_names::HOME_LABEL);
    let mut expected = other;
    expected["workspace_label"] = label.clone();
    assert_eq!(super::details::payload(&scope, true, true), expected);
    // As a repository it is known by its folder or by its id.
    let git = home.canonicalize().unwrap().join(".git");
    let own = crate::context_footprint::sha256_hex(&[git.to_str().unwrap()]);
    let another = "a".repeat(64);
    let elsewhere = home.join("tools");
    for (folder, hash, expected) in [
        (&home, &another, &label),
        (&elsewhere, &own, &label),
        (&elsewhere, &another, &json!("alex")),
    ] {
        scope.info.workspace_path = folder.to_str().unwrap().into();
        scope.info.identity.repository_label = Some("alex".into());
        scope.info.identity.repository_hash = Some(hash.clone());
        let sent = super::details::payload(&scope, true, true);
        assert_eq!(&sent["repository_label"], expected);
        assert_eq!(&sent["workspace_label"], expected);
    }
}

/// [safety] A saved file whose path has a name of the owner stays off the list.
#[test]
fn a_file_with_a_name_of_the_owner_is_not_listed() {
    let mut scope = scope_with_file();
    let alone = super::details::payload(&scope, true, true);
    let account = crate::upload_policy::owner_names::account().unwrap();
    let day = day_of(base_now().date());
    for path in [
        format!("docs/{account}/a.md"),
        account.to_uppercase(),
        format!("logs/{}-b/c.md", {
            let home = crate::snapshot_sync::home_dir().unwrap();
            let home = home.to_str().unwrap().to_string();
            home.replace(|c: char| !c.is_ascii_alphanumeric(), "-")
        }),
    ] {
        let mut key = scope.agg.all_files.keys().next().unwrap().clone();
        key.path = path.into();
        let totals = *scope.agg.all_files.values().next().unwrap();
        scope.agg.day_files.insert((day, key.clone()), totals);
        scope.agg.all_files.insert(key, totals);
    }
    let sent = super::details::payload(&scope, true, true);
    assert_eq!(sent, alone);
    // Sent without names, the totals count these files too.
    let off = withheld_payload(&scope, true, false);
    assert_eq!(off["top_files_withheld"]["files"], 4);
    assert!(!off.to_string().contains(account));
}

#[test]
fn names_off_omits_file_rows_and_keeps_the_same_body_otherwise() {
    let scope = scope_with_file();
    let on = super::details::payload(&scope, true, true);
    assert!(on.to_string().contains(FILE));
    assert!(on["top_files"].is_array());
    assert!(on["top_files_7d"].is_array());

    let off = super::details::payload(&scope, true, false);
    assert!(!off.to_string().contains(FILE));
    assert!(off.get("top_files").is_none());
    assert!(off.get("top_files_7d").is_none());
    assert_eq!(off["daily_aggregates"], on["daily_aggregates"]);
    assert_eq!(off["session_count_window"], on["session_count_window"]);
    assert_eq!(off["sessions_7d"].is_array(), on["sessions_7d"].is_array());
    assert!(off["tools"].as_array().unwrap().is_empty());
}

#[test]
fn a_label_flip_alone_uploads_once_and_an_old_ack_stays_quiet() {
    let dir = scratch("upload-policy-flip");
    let now = base_now();
    let window = Window::ending(day_of(now.date()));
    let scope = scope_with_file();
    let mut capture = Capture::default();
    let upload = |capture: &mut Capture, on: bool| {
        let mut target = UploadTarget {
            uploader: capture,
            machine_id: "machine-test",
            destination: "test-destination",
            policy: labels(on),
            details_enabled: false,
            names_withheld: false,
            start: None,
        };
        upload_scope(&dir, Source::Claude, &scope, &mut target, now, window).outcome
    };
    assert_eq!(upload(&mut capture, true), UploadOutcome::Uploaded);
    assert_eq!(upload(&mut capture, true), UploadOutcome::Unchanged);
    assert_eq!(upload(&mut capture, false), UploadOutcome::Uploaded);
    assert_eq!(upload(&mut capture, false), UploadOutcome::Unchanged);
    assert_eq!(upload(&mut capture, true), UploadOutcome::Uploaded);
    assert_eq!(capture.payloads.len(), 3);
    assert!(capture.payloads[0]["top_files"].is_array());
    assert!(capture.payloads[1].get("top_files").is_none());

    // An ack saved before this field existed matches any setting.
    let path = ack_path(&dir, Source::Claude, &scope.scope_id);
    let mut ack: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    ack.as_object_mut().unwrap().remove("names_enabled");
    fs::write(&path, serde_json::to_vec(&ack).unwrap()).unwrap();
    assert_eq!(upload(&mut capture, false), UploadOutcome::Unchanged);
    fs::remove_dir_all(dir).unwrap();
}

fn withheld_payload(scope: &Scope, names_withheld: bool, on: bool) -> Value {
    let now = base_now();
    let window = Window::ending(day_of(now.date()));
    let mut capture = Capture::default();
    let target = UploadTarget {
        uploader: &mut capture,
        machine_id: "machine-test",
        destination: "test-destination",
        policy: labels(on),
        details_enabled: true,
        names_withheld,
        start: None,
    };
    let (request, _) = build_request(scope, Source::Claude, &target, now, window, 0);
    serde_json::to_value(&request).unwrap()
}

#[test]
fn top_files_withheld_sums_every_file_before_the_top_cut() {
    let mut scope = scope_with_file();
    let day = day_of(base_now().date());
    let extra = UPLOAD_TOP_FILES as u64 + 29;
    for n in 0..extra {
        let key = FileKey {
            path: format!("{FILE}-{n}").into(),
            kind: Kind::FilesRead,
            part: crate::composition_kinds::Part::FileTool,
        };
        let totals = FileTotals {
            events: 2,
            tokens: 100,
            last: Some(base_now().unix_timestamp()),
        };
        scope.agg.day_files.insert((day, key.clone()), totals);
        scope.agg.all_files.insert(key, totals);
    }
    // Inside 30 days, outside 7: only the 30-day totals count it.
    let older = FileKey {
        path: format!("{FILE}-older").into(),
        kind: Kind::FilesRead,
        part: crate::composition_kinds::Part::FileTool,
    };
    let older_totals = FileTotals {
        events: 3,
        tokens: 500,
        last: Some(base_now().unix_timestamp()),
    };
    scope
        .agg
        .day_files
        .insert((day - 10, older.clone()), older_totals);
    scope.agg.all_files.insert(older, older_totals);
    let off = withheld_payload(&scope, true, false);
    assert_eq!(
        off["top_files_withheld"],
        json!({"files": extra + 2, "events": extra * 2 + 4, "tokens": extra * 100 + 540})
    );
    assert_eq!(
        off["top_files_withheld_7d"],
        json!({"files": extra + 1, "events": extra * 2 + 1, "tokens": extra * 100 + 40})
    );
    assert!(off.get("top_files_7d").is_none());
    assert!(!off.to_string().contains(FILE));
    assert!(off.get("top_files").is_none());
    for key in ["top_files_withheld", "top_files_withheld_7d"] {
        assert!(withheld_payload(&scope, false, false).get(key).is_none());
        assert!(withheld_payload(&scope, true, true).get(key).is_none());
    }
}

#[test]
fn a_changed_roster_defers_a_saved_scope_without_an_ack() {
    use crate::{snapshot_roots::confirmed, snapshots::SnapshotSource};
    let dir = scratch("composition-change");
    let roster = confirmed::Scope::capture(&dir, &dir, SnapshotSource::ClaudeCode).unwrap();
    let now = base_now();
    let scope = scope_with_file();
    let mut capture = Capture::default();
    let mut target = UploadTarget {
        uploader: &mut capture,
        machine_id: "machine-test",
        destination: "test-destination",
        policy: labels(true),
        details_enabled: false,
        names_withheld: false,
        start: None,
    };
    confirmed::tests::change_roster(&dir, SnapshotSource::ClaudeCode);
    let result = super::super::upload::upload_checked(
        &dir,
        Source::Claude,
        &scope,
        &mut target,
        now,
        Window::ending(day_of(now.date())),
        Some(&roster),
        None,
        None,
    );
    assert_eq!(result.outcome, UploadOutcome::Failed);
    assert!(capture.payloads.is_empty());
    assert!(!ack_path(&dir, Source::Claude, &scope.scope_id).exists());
    fs::remove_dir_all(dir).unwrap();
}
