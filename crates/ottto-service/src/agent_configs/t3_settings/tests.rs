//! T3 Code settings reader: T3 Code's own resolution rules, the account
//! match, the file states, and the secrets that must never be decoded.

use super::{host_app_settings, idle_compaction_modes, parse, resolve, Home};
use crate::test_scratch::{write_private_file, ScratchDir};
use ottto_core::ClaudeConfigDirSlot;
use ottto_protocol::ClaudeAccountsStatusV1;
use serde_json::{json, Value};
use std::path::Path;

const SETTINGS: &str = ".t3/userdata/settings.json";

/// The default account plus one registered account at `~/claude-work`.
fn status(home: &Path) -> ClaudeAccountsStatusV1 {
    let work = home
        .join("claude-work")
        .to_str()
        .expect("utf-8 home")
        .to_owned();
    let service = ClaudeConfigDirSlot::Registered {
        config_dir: work.clone(),
    }
    .service_name();
    serde_json::from_value(json!({
        "schema_version": 1,
        "consent": "consent_required",
        "setup_operation": {"state": "idle"},
        "default_slot": {
            "slot_id": "default",
            "ownership": "external",
            "service_name": ClaudeConfigDirSlot::Default.service_name()
        },
        "external_slots": [{
            "slot_id": "work",
            "ownership": "external",
            "config_dir": work,
            "service_name": service
        }],
        "capacity": {"max_slots": 8, "used_slots": 2, "remaining_slots": 6}
    }))
    .expect("status fixture")
}

fn write(home: &Path, relative: &str, body: &str) {
    let path = home.join(relative);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    write_private_file(&path, body);
}

/// A fresh home with both account folders and `~/alias` linking to home.
fn home() -> ScratchDir {
    let home = ScratchDir::canonical("t3-settings");
    std::fs::create_dir_all(home.join("claude-work")).expect("work folder");
    std::fs::create_dir_all(home.join(".claude")).expect("default folder");
    std::os::unix::fs::symlink(&*home, home.join("alias")).expect("alias link");
    home
}

/// The entry as the Mac app receives it, without its clock.
fn entry(home: &Path) -> Option<Value> {
    let entry = host_app_settings(&status(home), home, false, None)?;
    let mut value = serde_json::to_value(entry).expect("entry json");
    value.as_object_mut().expect("object").remove("observed_at");
    Some(value)
}

fn idle(mode: &str, source: &str) -> Value {
    json!({"mode": mode, "source": source})
}

fn window(source: &str) -> Value {
    json!({"source": source})
}

/// T3 Code's built-in provider on the default account.
fn built_in(idle: Value) -> Value {
    json!({
        "slot_id": "default",
        "label": "Claude",
        "default_provider": true,
        "match_basis": "default_folder_unconfirmed",
        "enabled": true,
        "enabled_in_projects": 0,
        "auto_compact_after": window("claude_default"),
        "compact_idle_threads": idle
    })
}

fn row(slot_id: &str, label: &str, auto: Value, idle: Value) -> Value {
    json!({
        "slot_id": slot_id,
        "label": label,
        "default_provider": false,
        "match_basis": "configured_folder",
        "enabled": true,
        "enabled_in_projects": 0,
        "auto_compact_after": auto,
        "compact_idle_threads": idle
    })
}

fn ok(background: Option<bool>, unmatched: u16, providers: Vec<Value>) -> Value {
    let mut value = json!({
        "app": "t3_code",
        "settings_file": "ok",
        "unmatched_providers": unmatched,
        "providers": providers
    });
    if let Some(background) = background {
        value["background_compaction"] = json!(background);
    }
    value
}

/// [behaviour] Each settings file shape gives the rows T3 Code itself would
/// use: the built-in provider, display names (never a provider id), set and
/// not-set windows with the account folder's own fallback, "Use default" and
/// its app-wide sources, machine-wide off with per-project on, two providers
/// on one login, providers on another login or no login, and values T3 Code
/// would reject.
#[test]
fn t3_settings_rows_follow_t3_code_rules() {
    let on_return_default = || idle("on_return", "default");
    let cases: Vec<(&str, Value, Option<&str>, Value)> = vec![
        (
            "empty file: only the built-in provider",
            json!({}),
            None,
            ok(Some(false), 0, vec![built_in(on_return_default())]),
        ),
        (
            "custom provider with set values beside the built-in one",
            json!({
                "idleCompaction": "onReturn",
                "backgroundCompactionEnabled": true,
                "providerInstances": {"claudeAgent_work": {
                    "driver": "claudeAgent",
                    "displayName": "Claude Work",
                    "config": {
                        "homePath": "~/claude-work",
                        "autoCompactWindow": "300000",
                        "idleCompaction": "beforeCacheExpires"
                    }
                }}
            }),
            None,
            ok(
                Some(true),
                0,
                vec![
                    built_in(idle("on_return", "global")),
                    row(
                        "work",
                        "Claude Work",
                        json!({"source": "app", "tokens": 300000}),
                        idle("before_cache_expires", "instance"),
                    ),
                ],
            ),
        ),
        (
            "older boolean switch on",
            json!({"compactIdleThreads": true}),
            None,
            ok(
                Some(false),
                0,
                vec![built_in(idle("before_cache_expires", "global"))],
            ),
        ),
        (
            "older switch holding a mode",
            json!({"compactIdleThreads": "off"}),
            None,
            ok(Some(false), 0, vec![built_in(idle("off", "global"))]),
        ),
        (
            "app-wide mode beats the older switch",
            json!({"idleCompaction": "off", "compactIdleThreads": true}),
            None,
            ok(Some(false), 0, vec![built_in(idle("off", "global"))]),
        ),
        (
            "off machine-wide, on in two projects; the folder's own window",
            json!({
                "providerInstances": {
                    "claudeAgent": {"driver": "claudeAgent", "enabled": false},
                    "claudeAgent_work": {
                        "driver": "claudeAgent",
                        "config": {"enabled": false, "homePath": "~/claude-work"}
                    }
                },
                "projectSettingsOverrides": {
                    "p1": {"providerInstances": {"claudeAgent_work": {"enabled": true}}},
                    "p2": {"providerInstances": {
                        "claudeAgent_work": {"enabled": true},
                        "claudeAgent": {"enabled": false}
                    }},
                    "p3": {"scripts": [1]}
                }
            }),
            Some(r#"{"autoCompactWindow": 400000}"#),
            {
                let mut default = built_in(on_return_default());
                default["enabled"] = json!(false);
                default["auto_compact_after"] =
                    json!({"source": "claude_settings", "tokens": 400000});
                let mut work = row(
                    "work",
                    "Claude",
                    window("claude_default"),
                    on_return_default(),
                );
                work["enabled"] = json!(false);
                work["enabled_in_projects"] = json!(2);
                ok(Some(false), 0, vec![default, work])
            },
        ),
        (
            "two providers on one login stay two rows; other logins counted",
            json!({"providerInstances": {
                "claudeB": {"driver": "claudeAgent", "displayName": "Review",
                            "config": {"homePath": "~/./claude-work"}},
                "claudeA": {"driver": "claudeAgent", "displayName": "Team",
                            "config": {"homePath": "~/claude-work/"}},
                "claudeAlias": {"driver": "claudeAgent", "config": {"homePath": "~/alias/claude-work"}},
                "claudeHome": {"driver": "claudeAgent", "config": {"homePath": "~/.claude"}},
                "claudeRelative": {"driver": "claudeAgent", "config": {"homePath": "relative/dir"}},
                "claudeMissing": {"driver": "claudeAgent", "config": {"homePath": "~/missing"}},
                "codex": {"driver": "codex", "config": {"homePath": "~/claude-work"}}
            }}),
            Some(r#"{"autoCompactWindow": "auto"}"#),
            ok(
                Some(false),
                4,
                vec![
                    built_in(on_return_default()),
                    row(
                        "work",
                        "Team",
                        window("claude_default"),
                        on_return_default(),
                    ),
                    row(
                        "work",
                        "Review",
                        window("claude_default"),
                        on_return_default(),
                    ),
                ],
            ),
        ),
        (
            "values T3 Code rejects; unnamed providers are \"Claude\"",
            json!({
                "idleCompaction": "beforeCacheExpires",
                "backgroundCompactionEnabled": "yes",
                "providerInstances": {
                    "claudeAgent": {"driver": "claudeAgent", "displayName": 7,
                                    "config": {"autoCompactWindow": "99", "idleCompaction": "off"}},
                    "claudeX": {"driver": "claudeAgent", "displayName": "  X  ",
                                "config": {"homePath": "~/claude-work", "idleCompaction": "sometimes"}},
                    "claudeNoName": {"driver": "claudeAgent", "config": {"homePath": "~/claude-work"}},
                    "9bad": {"driver": "claudeAgent"},
                    "notObject": "x",
                    "noDriver": {"config": {}}
                }
            }),
            Some("{not json"),
            {
                let global = || idle("before_cache_expires", "global");
                let mut default = built_in(global());
                default["auto_compact_after"] = window("app_invalid");
                ok(
                    None,
                    0,
                    vec![
                        default,
                        row("work", "Claude", window("claude_default"), global()),
                        row("work", "X", window("claude_default"), global()),
                    ],
                )
            },
        ),
        (
            "per-model windows in the folder's settings",
            json!({}),
            Some(
                r#"{"autoCompactWindow": 300000, "modelSettings": {"claude-opus-4-8": {"autoCompactWindow": 500000}}}"#,
            ),
            {
                let mut default = built_in(on_return_default());
                default["auto_compact_after"] =
                    json!({"source": "claude_settings_per_model", "tokens": 300000});
                ok(Some(false), 0, vec![default])
            },
        ),
        (
            "unreadable folder settings leave the fallback unknown",
            json!({}),
            Some("{not json"),
            {
                let mut default = built_in(on_return_default());
                default["auto_compact_after"] = window("unknown");
                ok(Some(false), 0, vec![default])
            },
        ),
    ];
    for (name, settings, claude_settings, expected) in cases {
        let home = home();
        write(&home, SETTINGS, &settings.to_string());
        if let Some(body) = claude_settings {
            write(&home, ".claude/settings.json", body);
        }
        assert_eq!(entry(&home), Some(expected), "{name}");
    }
}

/// [behaviour] Count the built-in default and project-only providers before
/// matching accounts. Disabled providers and other drivers contribute nothing.
#[test]
fn idle_modes_include_only_enabled_claude_providers() {
    let home = home();
    write(&home, SETTINGS, "{}");
    let modes = || json!(idle_compaction_modes(&home));
    assert_eq!(modes(), json!(["on_return"]));

    let settings = json!({
        "providerInstances": {
            "extra": {"driver": "claudeAgent", "enabled": false,
                      "config": {"homePath": "~/unmatched", "idleCompaction": "off"}},
            "unused": {"driver": "claudeAgent",
                       "config": {"enabled": false, "idleCompaction": "beforeCacheExpires"}}
        },
        "projectSettingsOverrides": {
            "project": {"providerInstances": {"extra": {"enabled": true}}}
        }
    });
    write(&home, SETTINGS, &settings.to_string());
    assert_eq!(modes(), json!(["off", "on_return"]));

    let disabled = json!({"providerInstances": {
        "claudeAgent": {"driver": "claudeAgent", "enabled": false},
        "codex": {"driver": "codex"}
    }});
    write(&home, SETTINGS, &disabled.to_string());
    assert_eq!(idle_compaction_modes(&home), None);
}

/// [safety] The unattended scan leaves an oversized settings file unread.
/// The Mac app's own reader, asked for by a person, still reads it.
#[test]
fn the_scan_leaves_an_oversized_settings_file_unread() {
    let home = home();
    let small = json!({"idleCompaction": "off", "pad": "a".repeat(1024)});
    write(&home, SETTINGS, &small.to_string());
    assert_eq!(json!(idle_compaction_modes(&home)), json!(["off"]));
    let large = json!({"idleCompaction": "off", "pad": "a".repeat(300 * 1024)});
    write(&home, SETTINGS, &large.to_string());
    assert_eq!(idle_compaction_modes(&home), None);
}

/// [behaviour] A known override cannot stand in for an unknown default.
#[test]
fn one_unknown_idle_mode_withholds_all_modes() {
    let home = home();
    let settings = json!({
        "idleCompaction": "futureMode",
        "providerInstances": {
            "a": {"driver": "claudeAgent", "config": {"idleCompaction": "off"}}
        }
    });
    write(&home, SETTINGS, &settings.to_string());
    assert_eq!(idle_compaction_modes(&home), None);
}

/// [behaviour] A provider list that is there but is not an object says
/// nothing about the providers, so no modes are sent. A file without the
/// key still means T3 Code's built-in provider.
#[test]
fn a_provider_list_of_the_wrong_shape_withholds_all_modes() {
    let home = home();
    for wrong in [
        json!(null),
        json!([]),
        json!("claudeAgent"),
        json!(1),
        json!(true),
    ] {
        let settings = json!({"idleCompaction": "off", "providerInstances": wrong});
        write(&home, SETTINGS, &settings.to_string());
        assert_eq!(idle_compaction_modes(&home), None, "{settings}");
    }
    write(
        &home,
        SETTINGS,
        &json!({"idleCompaction": "off"}).to_string(),
    );
    assert_eq!(json!(idle_compaction_modes(&home)), json!(["off"]));
    let empty = json!({"idleCompaction": "off", "providerInstances": {}});
    write(&home, SETTINGS, &empty.to_string());
    assert_eq!(json!(idle_compaction_modes(&home)), json!(["off"]));
}

/// [behaviour] The file states the Mac app can show: no file means no entry;
/// a byte order mark is accepted; comments, trailing commas (accepted only by
/// T3 Code's lenient parser), torn JSON, a repeated key, a non-object and a
/// link are unreadable, and none of them carries a value.
#[test]
fn t3_settings_file_states() {
    let home = home();
    assert_eq!(entry(&home), None, "no file");
    assert_eq!(idle_compaction_modes(&home), None);
    let cases = [
        ("\u{feff}{}", "ok"),
        ("{ // note\n}", "unreadable"),
        (r#"{"idleCompaction": "off",}"#, "unreadable"),
        (r#"{"providerInstances": {"#, "unreadable"),
        (
            r#"{"idleCompaction": "off", "idleCompaction": "onReturn"}"#,
            "unreadable",
        ),
        ("[]", "unreadable"),
    ];
    for (body, state) in cases {
        write(&home, SETTINGS, body);
        let actual = entry(&home).expect("entry");
        assert_eq!(actual["settings_file"], state, "{body}");
        if state != "ok" {
            assert_eq!(actual["providers"], json!([]), "{body}");
            assert_eq!(idle_compaction_modes(&home), None, "{body}");
        }
    }
    let real = home.join("real-settings.json");
    write_private_file(&real, "{}");
    std::fs::remove_file(home.join(SETTINGS)).expect("remove settings");
    std::os::unix::fs::symlink(&real, home.join(SETTINGS)).expect("settings link");
    let linked = entry(&home).expect("entry");
    assert_eq!(idle_compaction_modes(&home), None);
    assert_eq!(
        linked["settings_file"], "unreadable",
        "a link is never followed"
    );
}

/// [regress] Secrets in a provider's environment, its launch arguments and a
/// project's MCP servers are never decoded: they appear in no retained fact
/// and no Mac app entry. CI cannot inspect freed heap pages; the parser skips
/// those values in place and the file buffer is zeroed on drop.
#[test]
fn t3_settings_never_decode_secrets() {
    let body = json!({
        "providerInstances": {
            "claudeAgent_work": {
                "driver": "claudeAgent",
                "environment": {
                    "OTTTO_SENTINEL_NAME_9f2c": "sk-ant-SENTINEL-value-1",
                    "ANTHROPIC_API_KEY": {"secretRef": "SENTINEL-ref-2"}
                },
                "config": {"homePath": "~/claude-work", "launchArgs": "--settings SENTINEL-launch-3"}
            },
            "codex": {"driver": "codex", "environment": {"OPENAI_API_KEY": "SENTINEL-codex-4"}},
            "custom_codex": {"driver": "codex", "displayName": "  Example  ", "enabled": false,
                "config": {"homePath": "SENTINEL-ignored", "autoCompactWindow": "100000"}},
            "nested": {"driver": "codex", "config": {"enabled": false}}
        },
        "projectSettingsOverrides": {
            "p": {"mcpServers": {"x": {"env": {"TOKEN": "SENTINEL-mcp-5"}}}}
        }
    })
    .to_string();

    let parsed = resolve(parse(body.as_bytes()).expect("settings"), None, true);
    assert_eq!(parsed.providers.len(), 2);
    for provider in &parsed.providers {
        assert!(!provider.label.contains("SENTINEL"));
        if let Home::Configured(path) = &provider.home {
            assert!(!path.contains("SENTINEL"));
        }
    }

    let home = home();
    write(&home, SETTINGS, &body);
    let output = host_app_settings(&status(&home), &home, true, None).unwrap();
    assert!(!format!("{output:?}").contains("Example"));
    let row = json!(output);
    assert_eq!(
        row["codex_providers"],
        json!([
            {"label":"Codex","account":"default_unconfirmed","enabled":true},
            {"label":"Example","enabled":false},
            {"label":"Codex","enabled":false}
        ])
    );
    assert!(entry(&home).unwrap().get("codex_providers").is_none());
    let wire = row.to_string();
    assert!(!wire.contains("SENTINEL"), "{wire}");
    assert!(!wire.contains("claudeAgent_work"), "no provider id: {wire}");
    write(
        &home,
        SETTINGS,
        r#"{"providerInstances":{"codex":{"driver":"codex","config":{"homePath":"other"}}}}"#,
    );
    let output = host_app_settings(&status(&home), &home, true, None).unwrap();
    assert_eq!(
        json!(output)["codex_providers"],
        json!([{"label":"Codex","enabled":true}])
    );
}
