use super::*;
use crate::snapshots::line_delivery::{
    DeliveryEnd, DeliveryMode, FileView, LineObserver, PhysicalLine, Want,
};
use crate::snapshots::SnapshotUploadPolicy;
use crate::test_scratch::ScratchDir;
use crate::transcript_acquisition::FileObject;
use serde_json::json;
use std::sync::Arc;

fn rollout(records: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for record in records {
        out.extend_from_slice(serde_json::to_string(record).unwrap().as_bytes());
        out.push(b'\n');
    }
    out
}

fn parse(records: &[Value]) -> CodexPrelude {
    parse_prelude(std::io::Cursor::new(rollout(records))).unwrap()
}

fn meta(extra: Value) -> Value {
    let mut payload = json!({
        "id": "s1",
        "cwd": "/repo",
        "context_window": 258400,
        "base_instructions": {"text": "BASE-INSTRUCTIONS"},
    });
    for (key, value) in extra.as_object().unwrap() {
        payload[key] = value.clone();
    }
    json!({"type": "session_meta", "payload": payload})
}

fn message(role: &str, kind: Option<&str>, text: &str) -> Value {
    let mut payload = json!({
        "type": "message",
        "role": role,
        "content": [{"type": "input_text", "text": text}],
    });
    if let Some(kind) = kind {
        payload["internal_chat_message_metadata_passthrough"] =
            json!({"content_item_kinds": [kind]});
    }
    json!({"type": "response_item", "payload": payload})
}

/// The rendered skills listing of request 1.
fn skills_message(body: &str) -> Value {
    let text = format!("<skills_instructions>{body}</skills_instructions>");
    message("developer", Some(HOST_SKILLS_KIND), &text)
}

/// A listing of exactly the most bytes the feed keeps.
fn longest_listing() -> String {
    let heading = "### Available skills\n";
    heading.to_owned() + &"s".repeat(96 * 1024 - heading.len())
}

fn usage(input: u64) -> Value {
    json!({"type": "token_usage_record", "payload": {"usage": {"input_tokens": input}}})
}

const SKILLS_BODY: &str = "## Skills\nA skill is...\n### Skill roots\n- `r0` = `/home/u/.codex/skills/.system`\n- `r1` = `/repo/.agents/skills`\n- `r2` = `/home/u/.codex/plugins/cache/x/skills`\n### Available skills\n- imagegen: Make images. (file: r0/imagegen/SKILL.md)\n- deploy: Ship it. (file: r1/deploy/SKILL.md)\n- sheets: Spreadsheets. (file: r2/sheets/SKILL.md)\n";

#[test]
fn prelude_reads_world_state_and_stops_at_first_request() {
    let prelude = parse(&[
        meta(json!({})),
        json!({"type": "turn_context", "payload": {"model": "gpt-6.1-sol"}}),
        json!({"type": "world_state", "payload": {"full": true, "state": {
            "agents_md": {"directory": "/repo", "text": "GLOBAL"},
            "host_skills": {"entries": {}},
        }}}),
        message("developer", Some("permissions.instructions"), "PERMS"),
        skills_message(SKILLS_BODY),
        message("developer", Some("hooks.additional_context"), "HOOK"),
        message(
            "user",
            Some("agents_md.instructions"),
            "# AGENTS.md instructions for /repo\n\n<INSTRUCTIONS>\nGLOBAL\n</INSTRUCTIONS>",
        ),
        message(
            "user",
            Some("environments.environment_context"),
            "<environment_context>E</environment_context>",
        ),
        message(
            "user",
            Some("user.text"),
            "typed prompt that is never counted",
        ),
        usage(25_000),
        // After the first request: never read.
        json!({"type": "world_state", "payload": {"state": {"agents_md": {"text": "LATER"}}}}),
    ]);
    assert!(prelude.complete);
    assert!(prelude.is_owned_fresh_start());
    assert_eq!(prelude.cwd.as_deref(), Some("/repo"));
    assert_eq!(prelude.model.as_deref(), Some("gpt-6.1-sol"));
    assert_eq!(prelude.context_window, Some(258_400));
    assert_eq!(prelude.first_input_tokens, Some(25_000));
    assert_eq!(
        prelude.base_instructions_chars,
        "BASE-INSTRUCTIONS".len() as u64
    );
    assert_eq!(prelude.hook_chars, 4);
    let environment = "<environment_context>E</environment_context>".len() as u64;
    assert_eq!(prelude.other_harness_chars, 5 + environment);
    let agents = prelude.agents_md.unwrap();
    assert_eq!(agents.text, "GLOBAL");
    assert_eq!(agents.directory.as_deref(), Some("/repo"));
    assert_eq!(prelude.skills_body.as_deref(), Some(SKILLS_BODY));
}

/// [regress] Codex can supply instructions separately from skills before request one.
#[test]
fn startup_instructions_and_skills_survive_split_state() {
    let home = ScratchDir::new("split-state");
    let workspace = home.join("repo");
    fs::create_dir(&workspace).unwrap();
    fs::create_dir(home.join(".codex")).unwrap();
    fs::write(workspace.join("AGENTS.md"), "project").unwrap();
    fs::write(home.join(".codex/AGENTS.md"), "user").unwrap();
    let text = "user\n\n--- project-doc ---\n\nproject";
    let rendered = format!("# AGENTS.md instructions\n\n<INSTRUCTIONS>\n{text}\n</INSTRUCTIONS>");
    let agents = json!({"directory": workspace, "text": text});
    let skills = json!({"entries": {}});
    let full = json!({"host_skills": skills, "agents_md": agents});
    let update = json!({"type": "world_state", "payload": {"state": {
        "agents_md": agents, "environments": []
    }}});
    let output = json!({"type": "response_item", "payload": {"type": "reasoning"}});
    let late =
        json!({"type": "world_state", "payload": {"state": {"agents_md": {"text": "late"}}}});
    for (first, tail) in [
        (json!({"host_skills": skills}), vec![update]),
        (full.clone(), vec![]),
        (full, vec![output, late]),
    ] {
        let mut rows = vec![
            meta(json!({"cwd": workspace, "timestamp": "2026-10-18T08:00:00Z"})),
            skills_message(SKILLS_BODY),
            json!({"type": "world_state", "payload": {"full": true, "state": first}}),
            message("user", Some(AGENTS_MD_KIND), &rendered),
        ];
        rows.extend(tail);
        rows.push(usage(123));
        let prelude = observed(&rows);
        assert_eq!(prelude.skills_body.as_deref(), Some(SKILLS_BODY));
        assert_eq!(prelude.chars(BlockKind::AgentsMd), char_count(&rendered));
        let body = request_json(&prelude, &home, &workspace).unwrap();
        let request: Value = serde_json::from_slice(&body).unwrap();
        let files = request["memory_files"].as_array().unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0]["source"], "User");
        assert_eq!(files[1]["source"], "Project");
    }
}

#[test]
fn forks_and_copied_parents_are_not_fresh_starts() {
    for extra in [
        json!({"forked_from_id": "parent"}),
        json!({"history_base": {"thread_id": "parent", "end_ordinal_exclusive": 4}}),
        json!({"subagent_history_start_ordinal": 3}),
        json!({"thread_source": "agent_created_thread"}),
    ] {
        let prelude = parse(&[meta(extra.clone()), usage(1)]);
        assert!(prelude.is_fork, "{extra}");
        assert!(!prelude.is_owned_fresh_start());
    }
    let copied = parse(&[
        meta(json!({})),
        json!({"type": "session_meta", "payload": {"id": "parent"}}),
        usage(1),
    ]);
    assert!(copied.is_fork);
    let plain = parse(&[meta(json!({"forked_from_id": null})), usage(1)]);
    assert!(!plain.is_fork);
}

#[test]
fn token_count_event_also_closes_the_prelude() {
    let prelude = parse(&[
        meta(json!({"context_window": null})),
        json!({"type": "event_msg", "payload": {"type": "token_count", "info": {
            "last_token_usage": {"input_tokens": 777}, "model_context_window": 400000}}}),
    ]);
    assert!(prelude.complete);
    assert_eq!(prelude.first_input_tokens, Some(777));
    assert_eq!(prelude.context_window, Some(400_000));
}

#[test]
fn zero_context_estimates_do_not_end_the_prelude() {
    let estimate = |kind: &str| match kind {
        "record" => usage(0),
        _ => json!({"type": "event_msg", "payload": {"type": "token_count", "info": {
            "last_token_usage": {"input_tokens": 0}, "total_token_usage": {"input_tokens": 0}}}}),
    };
    for kind in ["record", "event"] {
        let prelude = parse(&[
            meta(json!({})),
            estimate(kind),
            message("user", Some(AGENTS_MD_KIND), "RULES"),
            usage(5),
        ]);
        assert_eq!(prelude.first_input_tokens, Some(5), "{kind}");
        assert_eq!(prelude.chars(BlockKind::AgentsMd), 5, "{kind}");
    }
}

#[test]
fn model_output_closes_request_one_blocks() {
    let prelude = parse(&[
        meta(json!({})),
        message("developer", Some("permissions.instructions"), "PERMS"),
        message("user", Some("user.text"), "go"),
        json!({"type": "response_item", "payload": {"type": "reasoning"}}),
        // Injected after the model answered: request 2's input.
        message("developer", Some("hooks.additional_context"), "LATE"),
        usage(10),
    ]);
    assert!(prelude.input_closed && !prelude.blocks_incomplete);
    assert_eq!(prelude.chars(BlockKind::Environment), 5);
    assert_eq!(prelude.chars(BlockKind::Prompt), 2);
    assert_eq!(prelude.chars(BlockKind::Hooks), 0);
    // The footprint's totals keep their window: up to the first usage record.
    assert_eq!((prelude.hook_chars, prelude.other_harness_chars), (4, 5));
}

#[test]
fn unlabeled_or_image_blocks_mark_request_one_incomplete() {
    let mut malformed = message("user", None, "x");
    malformed["payload"]["internal_chat_message_metadata_passthrough"] =
        json!({"content_item_kinds": [7]});
    let image = json!({"type": "response_item", "payload": {"type": "message", "role": "user",
        "content": [{"type": "input_image", "image_url": "data:"}],
        "internal_chat_message_metadata_passthrough": {"content_item_kinds": ["user.image"]}}});
    for row in [message("user", None, "unlabeled"), malformed, image] {
        let prelude = parse(&[meta(json!({})), row, usage(1)]);
        assert!(prelude.blocks_incomplete);
        assert_eq!(prelude.block_chars, [0; BLOCK_KINDS]);
    }
}

fn chain(files: &[(&str, &str, u64)]) -> Vec<ChainFile> {
    files
        .iter()
        .map(|(relative_path, name, size)| ChainFile {
            relative_path: relative_path.to_string(),
            name: name.to_string(),
            size: *size,
        })
        .collect()
}

fn items(
    text: &str,
    chain: &[ChainFile],
    user: Option<(&str, u64)>,
    limit: u64,
) -> Vec<ContextFootprintItemInput> {
    instruction_items(&InstructionInputs {
        text,
        chain,
        user_file: user,
        limit,
        salt: None,
    })
}

/// [safety] A file below a folder with a name of the owner keeps its size and
/// goes without its path.
#[test]
fn an_instruction_path_with_a_name_of_the_owner_is_left_out() {
    let owner = crate::upload_policy::owner_names::account().unwrap();
    let files = chain(&[
        ("AGENTS.md", "AGENTS.md", 4),
        (&format!("team/{owner}/AGENTS.md"), "AGENTS.md", 6),
    ]);
    let out = items("root\n\nnested", &files, None, 32_768);
    let row = |item: &ContextFootprintItemInput| {
        let bytes = item.file_counts.file_bytes;
        (item.name.clone(), item.relative_path.clone(), bytes)
    };
    let name = || "AGENTS.md".to_string();
    assert_eq!(
        out.iter().map(row).collect::<Vec<_>>(),
        [(name(), Some(name()), Some(4)), (name(), None, Some(6))]
    );
}

#[test]
fn user_and_project_chain_split_into_files() {
    let root = "root rules\n";
    let nested = "nested\nrules";
    let text = format!("global{PROJECT_DOC_SEPARATOR}{root}\n\n{nested}");
    let files = chain(&[
        ("AGENTS.md", "AGENTS.md", root.len() as u64),
        ("backend/AGENTS.md", "AGENTS.md", nested.len() as u64),
    ]);
    let out = items(&text, &files, Some(("AGENTS.md", 7)), 32_768);
    assert_eq!(out.len(), 3);
    assert_eq!(out[0].source.as_deref(), Some("User"));
    // Codex trims the user file: disk bytes, but no whole-file line count.
    assert_eq!(out[0].file_counts.file_bytes, Some(7));
    assert_eq!(out[0].file_counts.file_lines, None);
    assert_eq!(out[0].tokens, 6);
    assert_eq!(out[1].relative_path.as_deref(), Some("AGENTS.md"));
    assert_eq!(out[1].file_counts.file_bytes, Some(root.len() as u64));
    assert_eq!(out[1].file_counts.file_lines, Some(1));
    assert_eq!(out[2].relative_path.as_deref(), Some("backend/AGENTS.md"));
    assert_eq!(out[2].file_counts.file_lines, Some(2));
    assert_eq!(out[2].file_counts.file_chars, Some(12));
    assert_eq!(out[2].tokens, 12);
    assert!(out.iter().all(|item| item.kind == "memory_file"));
    assert!(out
        .iter()
        .all(|item| item.file_counts.truncated_by_limit == Some(false)));
}

#[test]
fn changed_files_fall_back_without_guessing_boundaries() {
    let single = chain(&[("AGENTS.md", "AGENTS.md", 99)]);
    let out = items(
        &format!("g{PROJECT_DOC_SEPARATOR}{}", "x".repeat(50)),
        &single,
        None,
        50,
    );
    assert_eq!(out[1].relative_path.as_deref(), Some("AGENTS.md"));
    assert_eq!(out[1].file_counts.truncated_by_limit, Some(true));

    let two = chain(&[
        ("AGENTS.md", "AGENTS.md", 3),
        ("sub/AGENTS.md", "AGENTS.md", 3),
    ]);
    let out = items(
        &format!("g{PROJECT_DOC_SEPARATOR}aaaa\n\nbbbb"),
        &two,
        None,
        32_768,
    );
    assert_eq!(out.len(), 2);
    assert_eq!(out[1].name, COMBINED_CHAIN_NAME);
    assert_eq!(out[1].relative_path, None);
    assert_eq!(out[1].file_counts.file_bytes, None);
    assert_eq!(out[1].tokens, 10);
}

#[test]
fn chain_walks_root_to_directory_override_first() {
    let root = ScratchDir::new("codex-session-start-chain");
    fs::create_dir(root.join(".git")).unwrap();
    fs::write(root.join("AGENTS.md"), "root").unwrap();
    let sub = root.join("backend");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("AGENTS.md"), "plain").unwrap();
    fs::write(sub.join("AGENTS.override.md"), "override!").unwrap();
    let deeper = sub.join("app");
    fs::create_dir(&deeper).unwrap();

    let found_root = project_root(&deeper).unwrap();
    assert_eq!(found_root, root.to_path_buf());
    let files = agents_md_chain(&deeper, Some(&found_root));
    assert_eq!(
        files,
        chain(&[
            ("AGENTS.md", "AGENTS.md", 4),
            ("backend/AGENTS.override.md", "AGENTS.override.md", 9),
        ])
    );
    // Without a project root only the directory itself is searched.
    assert_eq!(agents_md_chain(&sub, None).len(), 1);
}

#[test]
fn project_doc_limit_reads_top_level_key_only() {
    assert_eq!(project_doc_max_bytes(None), DEFAULT_PROJECT_DOC_MAX_BYTES);
    let config = "model = \"x\"\nproject_doc_max_bytes = 65_536 # bigger\n[profiles.a]\nproject_doc_max_bytes = 1\n"
        .parse()
        .unwrap();
    assert_eq!(project_doc_max_bytes(Some(&config)), 65_536);
    let profile_only = "[profiles.a]\nproject_doc_max_bytes = 1\n".parse().unwrap();
    assert_eq!(
        project_doc_max_bytes(Some(&profile_only)),
        DEFAULT_PROJECT_DOC_MAX_BYTES
    );
}

#[test]
fn skills_listing_becomes_sized_skill_items() {
    let context = SkillRootContext {
        project_root: Some(Path::new("/repo")),
        codex_home: Path::new("/home/u/.codex"),
        home: Path::new("/home/u"),
    };
    let (out, _) = skill_items(SKILLS_BODY, &context, skill_list_budget(200_000, None));
    let summary: Vec<(&str, &str)> = out
        .iter()
        .map(|item| (item.name.as_str(), item.source.as_deref().unwrap()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("imagegen", "System"),
            ("deploy", "Project"),
            ("sheets", "Plugin")
        ]
    );
    let line = "- deploy: Ship it. (file: r1/deploy/SKILL.md)";
    assert_eq!(out[1].tokens, line.len() as u64);
    assert!(out
        .iter()
        .all(|item| item.kind == "skill" && item.relative_path.is_none()));
}

/// [behaviour] The renderer rounds each row separately. Omission markers
/// consume budget but are not item rows.
#[test]
fn skill_list_matches_renderer_budget_units_and_omissions() {
    const ROWS: &str = "### Available skills\n- a: é🙂\n- b: z";
    const MARKER: &str = "- 1 additional skill omitted from this bounded skills list.";
    let body = format!("{ROWS}\n{MARKER}");
    let context = SkillRootContext {
        project_root: None,
        codex_home: Path::new("codex"),
        home: Path::new("home"),
    };
    for (window, config, limit, source) in [
        (258_400, None, 5_440, CodexSkillBudgetSource::ContextWindow),
        (1, None, 1, CodexSkillBudgetSource::ContextWindow),
        (258_400, Some(17), 17, CodexSkillBudgetSource::Config),
        (1, Some(20_000), 10_000, CodexSkillBudgetSource::Config),
    ] {
        let config = config.map(|value| {
            format!("[skills]\nmax_context_tokens = {value}")
                .parse::<DocumentMut>()
                .unwrap()
        });
        let budget = skill_list_budget(window, config.as_ref());
        let (items, plain) = skill_items(ROWS, &context, budget);
        assert_eq!(plain.omitted_skills, 0);
        assert_eq!(plain.approx_tokens, 5);
        assert_eq!(items.len(), 2);
        let (items, marked) = skill_items(&body, &context, budget);
        assert_eq!(items.len(), 2);
        assert_eq!(
            marked,
            CodexSkillListInput {
                approx_tokens: 20,
                budget_tokens: limit,
                budget_source: source,
                omitted_skills: 1,
                o200k_tokens: None,
            }
        );
    }

    let mut full = String::from("### Available skills\n");
    for n in 0..32 {
        let prefix = format!("- skill{n:02}: ");
        let suffix = " (file: skills/example)";
        let description = "x".repeat(679 - prefix.len() - suffix.len());
        full.push_str(&format!("{prefix}{description}{suffix}\n"));
    }
    let (_, full) = skill_items(&full, &context, skill_list_budget(258_400, None));
    assert_eq!(full.approx_tokens, full.budget_tokens);
}

/// [behaviour] Only the labeled listing is measured. Counting finishes before
/// the lend closes, and a withheld row cannot shift the emitted row counts.
#[test]
fn skill_line_o200k_counts_survive_feed_and_wire() {
    let workspace = ScratchDir::new("codex-skill-line-wire");
    let codex_home = workspace.join("codex");
    fs::create_dir(&codex_home).unwrap();
    let roots = [codex_home.join("sessions")];
    let feed = Arc::new(CodexPreludeFeed::default());
    let lines = [
        "- alpha: Lists files. (file: r0/alpha/SKILL.md)",
        "- workspace_path: Withheld name. (file: r0/hidden/SKILL.md)",
        "- beta: 日本語で書く 🙂 (file: r0/beta/SKILL.md)",
        "- gamma: (file: r0/gamma/SKILL.md)",
    ];
    let marker = "- 3 additional skills omitted from this bounded skills list.";
    let body = format!("### Available skills\n{}\n{marker}", lines.join("\n"));
    let rows = [
        meta(json!({"cwd":workspace.to_string_lossy(),"timestamp":"2026-10-18T08:00:00Z"})),
        message(
            "developer",
            Some("skills"),
            "### Available skills\n- unrelated: Other skill",
        ),
        skills_message(&body),
        usage(7),
    ];
    let view = fixture_view(&workspace.join("fixture"), DeliveryMode::Full, 0);
    let mut observer = feed.observer(&roots);
    assert_eq!(observer.begin(&view), Want::Lines);
    crate::start_token_meter::with_test_lend(|| {
        for (i, value) in rows.iter().enumerate() {
            observer.line(
                &view,
                &PhysicalLine {
                    end: i as u64 + 1,
                    value: Some(value),
                },
            );
        }
    });
    observer.end(&view, &DeliveryEnd::Incomplete);

    let (_, prelude, selected_home, _, _, exact, _) =
        feed.snapshot(SystemTime::now()).0.pop().unwrap();
    assert_eq!(selected_home, codex_home);
    let build = |skill_tokens: Option<&SkillTokenCounts>| {
        build_request(RequestInputs {
            login: None,
            prelude: &prelude,
            skill_tokens,
            workspace: &workspace,
            identity: resolve_repository_identity(&workspace, false),
            machine_id: "otm_test",
            labels_enabled: false,
            codex_home: &selected_home,
            home: &workspace,
            salt: None,
        })
        .unwrap()
    };
    let measured = build(Some(&exact));
    let wire = serde_json::to_value(&measured).unwrap();
    let unmeasured = build(None);
    let unmeasured_wire = serde_json::to_value(&unmeasured).unwrap();
    assert_eq!(measured.config_hash, unmeasured.config_hash);
    assert_ne!(
        request_content_hash_for_request(&measured).unwrap(),
        request_content_hash_for_request(&unmeasured).unwrap()
    );
    let reference = tiktoken_rs::o200k_base().unwrap();
    let count = |line: &str| reference.encode_ordinary(line).len();
    let kept = [(0, "alpha"), (2, "beta"), (3, "gamma")];
    assert_eq!(measured.skills.len(), kept.len());
    for (i, (row, name)) in kept.into_iter().enumerate() {
        assert_eq!(wire["skills"][i]["name"], name);
        assert_eq!(
            wire["skills"][i]["tokens"],
            lines[row].encode_utf16().count()
        );
        assert_eq!(wire["skills"][i]["o200k_tokens"], count(lines[row]));
        assert!(unmeasured_wire["skills"][i].get("o200k_tokens").is_none());
    }
    let row_total: usize = lines.iter().map(|line| count(line)).sum();
    let joined = lines.join("\n");
    assert_eq!(row_total, count(&joined));
    assert_eq!(
        row_total + count(marker),
        count(&format!("{joined}\n{marker}"))
    );
    assert_eq!(
        wire["codex_skill_list"],
        json!({"approx_tokens": 67, "budget_tokens": 5440, "budget_source": "context_window",
            "omitted_skills": 3, "o200k_tokens": row_total + count(marker)})
    );
    assert!(unmeasured_wire["codex_skill_list"]
        .get("o200k_tokens")
        .is_none());
    assert!(!wire.to_string().contains("日本語で書く"));
    assert!(!wire.to_string().contains("SKILL.md"));

    // A missing count even on a row withheld from upload invalidates the
    // aggregate, but the later rows still have their standalone counts.
    let partial = measure_skill_lines(&body, |line| {
        (line != lines[1]).then(|| reference.encode_ordinary(line).len() as u64)
    });
    let partial = serde_json::to_value(build(Some(&partial))).unwrap();
    assert!(partial["codex_skill_list"].get("o200k_tokens").is_none());
    assert_eq!(partial["skills"], wire["skills"]);
}

#[test]
fn request_carries_sizes_and_no_text() {
    let workspace = ScratchDir::new("codex-session-start-request");
    fs::create_dir(workspace.join(".git")).unwrap();
    fs::write(workspace.join("AGENTS.md"), "SECRET-RULE-TEXT").unwrap();
    let codex_home = ScratchDir::new("codex-session-start-home");
    let directory = workspace.to_string_lossy().into_owned();
    let prelude = CodexPrelude {
        cwd: Some(directory.clone()),
        complete: true,
        model: Some("gpt-6.1-sol".to_string()),
        context_window: Some(200_000),
        first_input_tokens: Some(25_000),
        started_at: Some(1_792_310_400),
        base_instructions_chars: 4_000,
        other_harness_chars: 400,
        agents_md: Some(LoadedAgentsMd {
            directory: Some(directory),
            text: "SECRET-RULE-TEXT".to_string(),
        }),
        skills_body: Some(SKILLS_BODY.to_string()),
        ..CodexPrelude::default()
    };
    let request = build_request(RequestInputs {
        login: None,
        prelude: &prelude,
        skill_tokens: None,
        workspace: &workspace,
        identity: RepositoryIdentity {
            repository_hash: Some("a".repeat(64)),
            repository_label: None,
            repository_label_source: None,
            repository_identity_source: Some("git_common_dir".to_string()),
            workspace_kind: Some("repository_root".to_string()),
        },
        machine_id: "otm_test",
        labels_enabled: false,
        codex_home: &codex_home,
        home: Path::new("/home/u"),
        salt: Some(&[7; 32]),
    })
    .unwrap();
    assert_eq!(request.agent_source, "codex");
    assert_eq!(request.counter_source, COUNTER_SOURCE);
    assert_eq!(request.used_tokens, 25_000);
    assert_eq!(request.context_window_tokens, 200_000);
    assert_eq!(request.pct_context, 12.5);
    assert_eq!(request.memory_files.len(), 1);
    assert_eq!(
        request.memory_files[0].relative_path.as_deref(),
        Some("AGENTS.md")
    );
    assert_eq!(request.memory_files[0].file_counts.file_bytes, Some(16));
    assert_eq!(request.memory_files[0].file_counts.file_chars, Some(16));
    // A whole loaded file gets the shared device-salted hash recipe.
    assert_eq!(
        request.memory_files[0].file_counts.content_hash.as_deref(),
        Some(
            crate::context_file_counts::salted_content_hash(&[7; 32], b"SECRET-RULE-TEXT").as_str()
        )
    );
    assert_eq!(request.skills.len(), 3);
    let names: Vec<&str> = request.categories.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["System prompt", "Memory files", "Skills"]);
    // Characters, not tokens: the backend owns the ratio.
    assert_eq!(request.counter_source, "codex_rollout_prelude_chars_v1");
    assert_eq!(request.categories[0].tokens, 4_400);
    // Dated at the session start, not the upload.
    assert_eq!(request.captured_at, "2026-10-18T08:00:00Z");
    assert_eq!(request.workspace_label, None);
    let wire = serde_json::to_string(&request).unwrap();
    assert!(!wire.contains("SECRET-RULE-TEXT"));
    assert!(!wire.contains(&*workspace.to_string_lossy()));
}

#[test]
fn request_labels_need_a_fetched_hint_that_allows_them() {
    let workspace = ScratchDir::new("codex-session-start-label-policy");
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(&*workspace)
        .args(["init", "-q"])
        .status()
        .unwrap();
    assert!(status.success());
    let codex_home = ScratchDir::new("codex-session-start-label-policy-home");
    let prelude = CodexPrelude {
        cwd: Some(workspace.to_string_lossy().into_owned()),
        complete: true,
        model: Some("gpt-6.1-sol".to_string()),
        context_window: Some(200_000),
        first_input_tokens: Some(25_000),
        started_at: Some(1_792_310_400),
        ..CodexPrelude::default()
    };
    let request = |labels_enabled: bool| {
        serde_json::to_value(
            build_request(RequestInputs {
                login: None,
                prelude: &prelude,
                skill_tokens: None,
                workspace: &workspace,
                identity: resolve_repository_identity(&workspace, labels_enabled),
                machine_id: "otm_test",
                labels_enabled,
                codex_home: &codex_home,
                home: Path::new("/home/u"),
                salt: None,
            })
            .unwrap(),
        )
        .unwrap()
    };
    let hint = |labels: bool| {
        crate::snapshot_client::decode_activity_hint(json!({
            "source": "codex", "server_time": "2026-10-25T10:00:00Z",
            "record_count_15m": 0, "record_count_24h": 0,
            "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
            "workspace_labels_enabled": labels,
            "recommended_scan_after": "2026-10-25T10:05:00Z",
        }))
        .unwrap()
    };

    // Policy ON keeps today's labelled request.
    let on = request(SnapshotUploadPolicy::from_hint(&hint(true)).workspace());
    assert_eq!(on, request(true));
    assert!(on["workspace_label"].is_string());
    assert!(on["repository_label"].is_string());
    // Policy OFF and a failed hint fetch both withhold every label.
    let withheld = request(false);
    assert_eq!(
        request(SnapshotUploadPolicy::from_hint(&hint(false)).workspace()),
        withheld
    );
    assert_eq!(
        request(SnapshotUploadPolicy::MOST_PRIVATE.workspace()),
        withheld
    );
    for field in [
        "workspace_label",
        "workspace_label_source",
        "repository_label",
        "repository_label_source",
    ] {
        assert!(withheld[field].is_null(), "{field} must be withheld");
    }
    assert_eq!(withheld["repository_hash"], on["repository_hash"]);
}

#[test]
fn window_after_the_first_usage_record_is_still_read() {
    let prelude = parse(&[
        meta(json!({"context_window": null, "timestamp": "2026-10-18T08:00:00Z"})),
        message("user", Some("user.text"), "hi"),
        usage(321),
        json!({"type": "world_state", "payload": {"state": {"agents_md": {"text": "LATER"}}}}),
        json!({"type": "event_msg", "payload": {"type": "token_count", "info": {
            "last_token_usage": {"input_tokens": 999}, "model_context_window": 272000}}}),
    ]);
    assert!(prelude.complete);
    assert_eq!(prelude.first_input_tokens, Some(321));
    assert_eq!(prelude.context_window, Some(272_000));
    assert_eq!(prelude.agents_md, None);
    assert_eq!(prelude.started_at, Some(1_792_310_400));
}

fn write_rollout(
    feed: &Arc<CodexPreludeFeed>,
    roots: &[PathBuf],
    dir: &Path,
    name: &str,
    records: &[Value],
) {
    let path = dir.join(name);
    fs::write(&path, rollout(records)).unwrap();
    let mut view = fixture_view(&path, DeliveryMode::Full, 0);
    view.root = roots
        .iter()
        .position(|root| root == dir)
        .and_then(|i| u16::try_from(i).ok());
    deliver(feed, roots, view, records, DeliveryEnd::Complete);
}

#[test]
fn newest_session_start_wins_over_recent_activity() {
    let sessions = ScratchDir::new("codex-session-start-sessions");
    // A registered slot home's sessions folder is a second root.
    let slot_home = ScratchDir::new("codex-session-start-slot");
    let slot_sessions = slot_home.join("sessions");
    fs::create_dir(&slot_sessions).unwrap();
    let roots = [sessions.to_path_buf(), slot_sessions.clone()];
    let feed = Arc::new(CodexPreludeFeed::default());
    let support = ScratchDir::new("codex-session-start-support");
    let workspace = ScratchDir::new("codex-session-start-workspace");
    let cwd = workspace.to_string_lossy().into_owned();
    let start = |id: &str, at: &str| {
        vec![
            json!({"type": "session_meta", "payload": {"id": id, "cwd": cwd, "timestamp": at, "context_window": 1000}}),
            usage(10),
        ]
    };
    write_rollout(
        &feed,
        &roots,
        &slot_sessions,
        "rollout-newer.jsonl",
        &start("newer", "2026-10-18T09:00:00Z"),
    );
    // Written last (newest mtime) but started earlier: a resumed old session.
    write_rollout(
        &feed,
        &roots,
        &sessions,
        "rollout-older.jsonl",
        &start("older", "2026-10-17T09:00:00Z"),
    );
    write_rollout(
        &feed,
        &roots,
        &sessions,
        "rollout-fork.jsonl",
        &[
            json!({"type": "session_meta", "payload": {"id": "fork", "cwd": cwd, "timestamp": "2026-10-18T10:00:00Z", "forked_from_id": "newer", "context_window": 1000}}),
            usage(10),
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let chosen = select_candidates(&feed, &roots, &support, "dest", deadline);
    assert_eq!(chosen.len(), 1);
    assert_eq!(chosen[0].0.started_at, Some(1_792_314_000));
    // Read against the home that wrote it (its user file, skills, config).
    assert_eq!(chosen[0].2, slot_home.to_path_buf());
    // A second snapshot chooses the same observation with no reader.
    assert_eq!(feed.snapshot(SystemTime::now()).0.len(), 3);
    assert_eq!(
        select_candidates(&feed, &roots, &support, "dest", deadline),
        chosen
    );
    // Once that start is sent it is one observation: a week later it is
    // still not replayed and frees its slot for other repositories;
    // another destination still needs it.
    let week_ago = OffsetDateTime::now_utc() - time::Duration::days(8);
    write_json_atomic(
        &upload_cache_path(&support, &sha256_hex(&[cwd.as_str()])),
        &UploadCacheEntry {
            identity: "dest".to_string(),
            request_sha256: "h".to_string(),
            posted_at: week_ago.format(&Rfc3339).unwrap(),
            // 2026-10-18T09:00:00Z, the start of rollout-newer.
            started_at: Some(1_792_314_000),
        },
        JsonCacheKind::CodexPreludeFootprint,
    );
    assert!(select_candidates(&feed, &roots, &support, "dest", deadline).is_empty());
    // An older session resuming later is no newer observation either.
    write_rollout(
        &feed,
        &roots,
        &sessions,
        "rollout-older.jsonl",
        &start("older", "2026-10-17T09:00:00Z"),
    );
    assert!(select_candidates(&feed, &roots, &support, "dest", deadline).is_empty());
    assert_eq!(
        select_candidates(&feed, &roots, &support, "other", deadline),
        chosen
    );
    // A genuinely newer start is a new observation.
    write_rollout(
        &feed,
        &roots,
        &sessions,
        "rollout-newest.jsonl",
        &start("newest", "2026-10-18T11:00:00Z"),
    );
    let newer = select_candidates(&feed, &roots, &support, "dest", deadline);
    assert_eq!(newer.len(), 1);
    assert_eq!(newer[0].0.started_at, Some(1_792_321_200));
}

/// [regress] The listing is read from the message in each form Codex records
/// beside it. A start that names a listing but shows none is not sent, and
/// neither is an older one in its place.
#[test]
fn skills_come_from_the_rendered_listing_in_every_recorded_form() {
    let home = ScratchDir::new("codex-skill-forms");
    let sessions = home.join("sessions");
    fs::create_dir(&sessions).unwrap();
    let roots = [sessions.clone()];
    let support = home.join("support");
    let deadline = Instant::now() + Duration::from_secs(60);
    let listing = |name: &str| {
        format!("\n## Skills\nText.\n### Skill roots\n- `r0` = `/x/skills`\n### Available skills\n- {name}: Does it. (file: r0/{name}/SKILL.md)\n")
    };
    let body = |name: &str| json!({"body": listing(name)});
    let entries = |name: &str| {
        json!({"version": 1, "instructionsSent": true, "roots": {"r0": "/x/skills"},
            "entries": {format!("/x/skills/{name}"): {"fingerprint": "f", "shown": true}}})
    };
    let heading = |name: &str| format!("\n## Host skills{}", listing(name));
    let forms = [
        ("0.178.0", body("terminal"), Some(listing("terminal"))),
        ("0.179.0", entries("desktop"), Some(heading("desktop"))),
        ("0.180.0", entries("later"), Some(heading("later"))),
        ("0.178.0", body("unshown"), None),
        ("0.180.0", entries("unshown"), None),
        ("0.180.0", Value::Null, None),
    ];
    let mut names = Vec::new();
    for (n, (version, state, shown)) in forms.into_iter().enumerate() {
        let feed = Arc::new(CodexPreludeFeed::default());
        let start = |hour: usize, state: &Value, shown: Option<&str>| {
            let mut rows = vec![meta(json!({
                "cwd": home.to_path_buf(), "cli_version": version,
                "timestamp": format!("2026-10-18T{hour:02}:00:00Z"),
            }))];
            rows.extend(shown.map(skills_message));
            rows.push(json!({"type": "world_state", "payload": {"state": {"host_skills": state}}}));
            rows.push(usage(3));
            let file = format!("rollout-{n}-{hour}.jsonl");
            write_rollout(&feed, &roots, &sessions, &file, &rows);
        };
        start(8, &body("older"), Some(&listing("older")));
        start(9, &state, shown.as_deref());
        let chosen = select_candidates(&feed, &roots, &support, "dest", deadline);
        names.push(chosen.first().map(|start| {
            let request = request_json(&start.0, &home, &home).unwrap();
            let request: Value = serde_json::from_slice(&request).unwrap();
            let skills = request["skills"].as_array().unwrap();
            skills
                .iter()
                .map(|skill| skill["name"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }));
    }
    let named = |name: &str| Some(vec![name.to_string()]);
    assert_eq!(
        names,
        [
            named("terminal"),
            named("desktop"),
            named("later"),
            None,
            None,
            Some(vec![])
        ]
    );
}

#[test]
fn existing_footprint_disable_file_also_disables_codex() {
    let support = ScratchDir::new("codex-session-start-disable");
    assert!(!local_harvest_disabled(&support));
    fs::create_dir(support.join("context_footprint")).unwrap();
    fs::write(support.join("context_footprint").join("disabled"), "").unwrap();
    assert!(local_harvest_disabled(&support));
}

fn fixture_view(path: &Path, mode: DeliveryMode, start: u64) -> FileView {
    if !path.exists() {
        fs::write(path, b"").unwrap();
    }
    let (object, held) = FileObject::of(&fs::File::open(path).unwrap()).unwrap();
    FileView {
        source: SnapshotSource::Codex,
        object,
        mtime: held.modified().ok(),
        mode,
        root: Some(0),
        start,
    }
}
fn deliver(
    feed: &Arc<CodexPreludeFeed>,
    roots: &[PathBuf],
    view: FileView,
    rows: &[Value],
    end: DeliveryEnd,
) -> (Want, u64) {
    let mut observer = feed.observer(roots);
    let want = observer.begin(&view);
    let mut offset = view.start;
    if want == Want::Lines {
        for value in rows {
            offset += serde_json::to_vec(value).unwrap().len() as u64 + 1;
            observer.line(
                &view,
                &PhysicalLine {
                    end: offset,
                    value: Some(value),
                },
            );
        }
    }
    observer.end(&view, &end);
    (want, offset)
}
/// For the account-switch cases: one fresh session per list of meta rows
/// through the feed, then the folders one pass of `account` selects and how
/// many session starts it left out for their day.
pub(crate) fn folders_taken(
    sessions: &[Vec<Value>],
    account: &PassAccount,
) -> (BTreeSet<PathBuf>, usize) {
    let dir = ScratchDir::new("codex-account-switch-sessions");
    let support = ScratchDir::new("codex-account-switch-support");
    let roots = [dir.to_path_buf()];
    let feed = Arc::new(CodexPreludeFeed::default());
    for (n, metas) in sessions.iter().enumerate() {
        let mut rows = metas.clone();
        rows.push(usage(10));
        write_rollout(&feed, &roots, &dir, &format!("rollout-{n}.jsonl"), &rows);
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let (chosen, left) =
        select_for_account(&feed, &roots, &support, "dest", deadline, &[], account);
    let folders = chosen.into_iter().map(|candidate| candidate.1).collect();
    (folders, left)
}
/// One fresh session start in `workspace`, in the sessions folder of `codex_home`,
/// with this skill list.
pub(crate) fn deliver_start_in(
    feed: &Arc<CodexPreludeFeed>,
    codex_home: &Path,
    workspace: &Path,
    skills: Option<&str>,
) {
    let sessions = codex_home.join("sessions");
    let started = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
    let mut rows = vec![meta(json!({"cwd": workspace, "timestamp": started}))];
    rows.extend(skills.map(skills_message));
    rows.push(usage(3));
    let roots = [sessions.clone()];
    write_rollout(feed, &roots, &sessions, "rollout-start.jsonl", &rows);
}
/// One fresh owned session start through the feed, as snapshot sync delivers it.
pub(crate) fn deliver_fresh_start(feed: &Arc<CodexPreludeFeed>, dir: &Path) {
    let roots = [dir.join("sessions")];
    let view = fixture_view(&dir.join("fresh-start"), DeliveryMode::Full, 0);
    let rows = [meta(json!({})), usage(3)];
    let (want, _) = deliver(feed, &roots, view, &rows, DeliveryEnd::Complete);
    assert_eq!(want, Want::Lines);
}
fn observed(rows: &[Value]) -> CodexPrelude {
    let dir = ScratchDir::new("prelude-oracle");
    let roots = [dir.join("sessions")];
    let feed = Arc::new(CodexPreludeFeed::default());
    let view = fixture_view(&dir.join("fixture"), DeliveryMode::Full, 0);
    deliver(&feed, &roots, view, rows, DeliveryEnd::Complete);
    // Oracle returns a partial at EOF; LD holds that partial until terminal.
    let mut done = feed.snapshot(SystemTime::now()).0;
    assert_eq!(done.len(), 1);
    done.remove(0).1
}
fn request_json(prelude: &CodexPrelude, home: &Path, workspace: &Path) -> Option<Vec<u8>> {
    build_request(RequestInputs {
        login: None,
        prelude,
        skill_tokens: None,
        workspace,
        identity: RepositoryIdentity {
            repository_hash: None,
            repository_label: None,
            repository_label_source: None,
            repository_identity_source: None,
            workspace_kind: Some("non_git".into()),
        },
        machine_id: "otm_fixture",
        labels_enabled: false,
        codex_home: &home.join(".codex"),
        home,
        salt: None,
    })
    .map(|request| serde_json::to_vec(&request).unwrap())
}

#[test]
fn observer_oracle_requests_and_none_outcomes() {
    let home = ScratchDir::new("prelude-parity-home");
    let workspace = home.join("repo");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::write(workspace.join("AGENTS.md"), "project").unwrap();
    fs::write(home.join(".codex/AGENTS.md"), "user").unwrap();
    for text in ["project", "user", "user\n\n--- project-doc ---\n\nproject"] {
        for flags in [
            json!({}),
            json!({"context_window": 0}),
            json!({"timestamp": null}),
        ] {
            let mut m = meta(json!({"cwd": workspace, "timestamp": "2026-10-18T08:00:00Z"}));
            for (k, v) in flags.as_object().unwrap() {
                m["payload"][k] = v.clone();
            }
            let records = vec![
                m,
                json!({"type":"world_state","payload":{"state":{
                "agents_md":{"directory":workspace,"text":text}}}}),
                skills_message(SKILLS_BODY),
                message("developer", Some("hooks.additional_context"), "hook"),
                usage(0),
                usage(123),
            ];
            let oracle = parse(&records);
            let actual = observed(&records);
            assert_eq!(actual, oracle);
            let actual_json = request_json(&actual, &home, &workspace);
            let oracle_json = request_json(&oracle, &home, &workspace);
            assert_eq!(actual_json, oracle_json);
            assert_eq!(actual_json.is_some(), flags == json!({}));
            assert_eq!(oracle_json.is_some(), flags == json!({}));
            assert_eq!(actual_json.is_none(), flags != json!({}));
            assert_eq!(
                !actual_json.unwrap_or_default().is_empty(),
                flags == json!({})
            );
        }
    }
}

#[test]
fn pending_continuity_unchanged_wrong_offsets_restart_and_incomplete() {
    let dir = ScratchDir::new("prelude-continuity");
    let roots = [dir.join("sessions")];
    for delta in [-1i64, 0, 1] {
        let feed = Arc::new(CodexPreludeFeed::default());
        let full = fixture_view(&dir.join("fixture"), DeliveryMode::Full, 0);
        let (_, next) = deliver(
            &feed,
            &roots,
            full,
            &[meta(json!({"context_window":null})), usage(7)],
            DeliveryEnd::Complete,
        );
        assert_eq!(metric(&feed, "pending"), 1);
        let unchanged = FileView {
            mode: DeliveryMode::Unchanged,
            start: next,
            ..full
        };
        assert_eq!(
            deliver(&feed, &roots, unchanged, &[], DeliveryEnd::Complete).0,
            Want::Skip
        );
        let tail = FileView {
            mode: DeliveryMode::Tail,
            start: (next as i64 + delta) as u64,
            ..full
        };
        let window = json!({"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":99},"model_context_window":555}}});
        deliver(&feed, &roots, tail, &[window], DeliveryEnd::Incomplete);
        let done = feed.snapshot(SystemTime::now()).0;
        assert_eq!(done.len(), usize::from(delta == 0));
        assert_eq!(
            metric(&feed, "codex_prelude_gap_dropped"),
            usize::from(delta != 0)
        );
        // Restart with a warm acquisition prefix never manufactures a parser.
        let restarted = Arc::new(CodexPreludeFeed::default());
        for _ in 0..2 {
            deliver(&restarted, &roots, tail, &[], DeliveryEnd::Complete);
        }
        assert_eq!(metric(&restarted, "codex_prelude_unseen_prefix"), 1);
        // Full replaces Done as well as Pending, even when replacement fails.
        deliver(
            &feed,
            &roots,
            full,
            &[meta(json!({}))],
            DeliveryEnd::Incomplete,
        );
        assert!(feed.snapshot(SystemTime::now()).0.is_empty());
        deliver(
            &feed,
            &roots,
            full,
            &[meta(json!({})), usage(1)],
            DeliveryEnd::Incomplete,
        );
        assert_eq!(feed.snapshot(SystemTime::now()).0.len(), 1);
        assert_eq!(
            deliver(&feed, &roots, tail, &[], DeliveryEnd::Complete).0,
            Want::Skip
        );
    }
}

#[test]
fn root_snapshot_registration_filter_and_ties_precede_winner_selection() {
    let dir = ScratchDir::new("prelude-roots");
    let registered = dir.join("registered");
    let process = dir.join("process");
    let third = dir.join("third");
    let roots = [
        registered.join("sessions"),
        process.join("sessions"),
        third.join("archived_sessions"),
    ];
    let workspace = dir.join("repo");
    fs::create_dir(&workspace).unwrap();
    let support = dir.join("support");
    let feed = Arc::new(CodexPreludeFeed::default());
    let records = |at: &str| [meta(json!({"cwd":workspace,"timestamp":at})), usage(7)];
    for (i, at) in [
        "2026-10-18T08:00:00Z",
        "2026-10-18T09:00:00Z",
        "2026-10-18T08:00:00Z",
    ]
    .iter()
    .enumerate()
    {
        let mut view = fixture_view(&dir.join(format!("file{i}")), DeliveryMode::Full, 0);
        view.root = Some(i as u16);
        deliver(&feed, &roots, view, &records(at), DeliveryEnd::Complete);
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let chosen = select_candidates(&feed, &[roots[0].clone()], &support, "dest", deadline);
    assert_eq!(chosen.len(), 1);
    assert_eq!(chosen[0].2, registered);
    let all = feed.snapshot(SystemTime::now()).0;
    let expected = all
        .iter()
        .filter(|(_, _, h, _, _, _, _)| h != &process)
        .min_by_key(|r| r.0)
        .unwrap()
        .2
        .clone();
    let chosen = select_candidates(
        &feed,
        &[roots[2].clone(), roots[0].clone()],
        &support,
        "dest",
        deadline,
    );
    assert_eq!(chosen[0].2, expected);
    // The stored home survives process-root reorder/removal at upload.
    assert_eq!(feed.snapshot(SystemTime::now()).0.len(), 3);
    for ordinal in [None, Some(99)] {
        let mut view = fixture_view(&dir.join("missing"), DeliveryMode::Full, 0);
        view.root = ordinal;
        assert_eq!(
            deliver(
                &feed,
                &roots,
                view,
                &records("2026-10-18T08:00:00Z"),
                DeliveryEnd::Complete
            )
            .0,
            Want::Skip
        );
    }
    assert_eq!(metric(&feed, "root_missing"), 2);
}

#[test]
fn text_caps_are_utf8_safe_and_unuploadable_newest_still_suppresses_old() {
    let dir = ScratchDir::new("prelude-caps");
    let roots = [dir.join("sessions")];
    let workspace = dir.join("repo");
    fs::create_dir(&workspace).unwrap();
    let feed = Arc::new(CodexPreludeFeed::default());
    // Each text alone takes a start over its cap.
    for (hour, agents, skills) in [(8, 1, 1), (9, 65536, 1), (10, 1, 40000)] {
        let full = fixture_view(&dir.join(format!("file{hour}")), DeliveryMode::Full, 0);
        let at = format!("2026-10-18T{hour:02}:00:00Z");
        let text = "€".repeat(agents);
        let rows = [
            meta(json!({"cwd":workspace,"timestamp":at})),
            json!({"type":"world_state","payload":{"state":{"agents_md":{"text":text}}}}),
            skills_message(&format!("### Available skills\n{}", "€".repeat(skills))),
            usage(7),
        ];
        deliver(&feed, &roots, full, &rows, DeliveryEnd::Complete);
    }
    assert_eq!(metric(&feed, "text_capped"), 2);
    assert!(select_candidates(
        &feed,
        &roots,
        &dir.join("support"),
        "dest",
        Instant::now() + Duration::from_secs(60)
    )
    .is_empty());
    let old = Arc::new(CodexPreludeFeed::default());
    let full = fixture_view(&dir.join("expired"), DeliveryMode::Full, 0);
    deliver(
        &old,
        &roots,
        FileView {
            mtime: Some(SystemTime::UNIX_EPOCH),
            ..full
        },
        &[meta(json!({})), usage(2)],
        DeliveryEnd::Complete,
    );
    assert!(old.snapshot(SystemTime::now()).0.is_empty());
}

#[test]
fn dropped_byte_bound_and_newline_and_overlong_differences_are_explicit() {
    use std::io::Read;
    let rows = [
        meta(json!({})),
        json!({"padding":"x".repeat(2*1024*1024)}),
        usage(11),
    ];
    let oracle = parse_prelude(std::io::Cursor::new(rollout(&rows)).take(2 * 1024 * 1024)).unwrap();
    assert!(!oracle.complete);
    assert!(observed(&rows).complete);
    let mut bytes = rollout(&[meta(json!({})), usage(11)]);
    bytes.pop();
    assert!(
        parse_prelude(std::io::Cursor::new(&bytes))
            .unwrap()
            .complete
    );
    let dir = ScratchDir::new("prelude-differences");
    let roots = [dir.join("sessions")];
    let feed = Arc::new(CodexPreludeFeed::default());
    let view = fixture_view(&dir.join("fixture"), DeliveryMode::Full, 0);
    let (_, next) = deliver(
        &feed,
        &roots,
        view,
        &[meta(json!({}))],
        DeliveryEnd::Complete,
    );
    assert!(
        feed.snapshot(SystemTime::now()).0.is_empty(),
        "unterminated usage is not delivered"
    );
    deliver(
        &feed,
        &roots,
        FileView {
            start: next,
            mode: DeliveryMode::Tail,
            ..view
        },
        &[usage(11)],
        DeliveryEnd::Complete,
    );
    assert!(feed.snapshot(SystemTime::now()).0[0].1.complete);
    // LD delivers an overlong usage as Null; the unlimited oracle accepts it.
    let rows = [meta(json!({})), usage(11)];
    assert!(parse(&rows).complete);
    let fresh = Arc::new(CodexPreludeFeed::default());
    deliver(
        &fresh,
        &roots,
        view,
        &[rows[0].clone(), Value::Null],
        DeliveryEnd::Complete,
    );
    assert!(fresh.snapshot(SystemTime::now()).0.is_empty());
}

pub(crate) fn metric(feed: &CodexPreludeFeed, key: &str) -> usize {
    feed.metrics()
        .split_whitespace()
        .find_map(|field| {
            field
                .strip_prefix(&format!("{key}="))
                .and_then(|s| s.parse().ok())
        })
        .unwrap()
}
#[test]
fn pending_eviction_capacity_and_repeated_unseen_streams_stay_bounded() {
    let dir = ScratchDir::new("prelude-heap");
    let roots = [dir.join("sessions")];
    let feed = Arc::new(CodexPreludeFeed::default());
    let rows = [
        meta(json!({})),
        json!({"type":"world_state","payload":{"state":{"agents_md":{"text":"a".repeat(128*1024)}}}}),
        skills_message(&longest_listing()),
    ];
    let first = fixture_view(&dir.join("file0"), DeliveryMode::Full, 0);
    let (_, next) = deliver(&feed, &roots, first, &rows, DeliveryEnd::Complete);
    for i in 1..40 {
        let view = fixture_view(&dir.join(format!("file{i}")), DeliveryMode::Full, 0);
        deliver(&feed, &roots, view, &rows, DeliveryEnd::Complete);
        assert!(metric(&feed, "feed_bytes") <= 4 * 1024 * 1024);
    }
    assert!(metric(&feed, "evicted") > 0);
    assert_eq!(
        deliver(
            &feed,
            &roots,
            FileView {
                mode: DeliveryMode::Tail,
                start: next,
                ..first
            },
            &[usage(5)],
            DeliveryEnd::Complete
        )
        .0,
        Want::Skip
    );
    assert!(metric(&feed, "codex_prelude_unseen_prefix") > 0);
    // Repeated insert/remove must not hide retained container slots.
    for i in 0..200 {
        let view = fixture_view(&dir.join(format!("unseen{i}")), DeliveryMode::Tail, 9);
        deliver(&feed, &roots, view, &[], DeliveryEnd::Complete);
        deliver(
            &feed,
            &roots,
            FileView {
                mode: DeliveryMode::Full,
                start: 0,
                ..view
            },
            &[usage(2)],
            DeliveryEnd::Complete,
        );
        assert!(metric(&feed, "feed_bytes") <= 4 * 1024 * 1024);
    }
}

#[test]
fn scope_dedup_cap_ties_and_missing_start_preserve_phase_two_order() {
    let dir = ScratchDir::new("prelude-ranking");
    let roots = [dir.join("sessions")];
    let support = dir.join("support");
    let feed = Arc::new(CodexPreludeFeed::default());
    for i in 0..15 {
        let workspace = dir.join(format!("repo{i}"));
        fs::create_dir(&workspace).unwrap();
        let view = fixture_view(&dir.join(format!("file{i}")), DeliveryMode::Full, 0);
        deliver(
            &feed,
            &roots,
            view,
            &[
                meta(json!({"cwd":workspace,"timestamp":"2026-10-18T08:00:00Z"})),
                usage(9),
            ],
            DeliveryEnd::Complete,
        );
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut starts = feed.snapshot(SystemTime::now()).0;
    starts.sort_by_key(|s| s.0);
    let chosen = select_candidates(&feed, &roots, &support, "dest", deadline);
    assert_eq!(chosen.len(), 12);
    assert_eq!(
        chosen.iter().map(|c| c.0.cwd.clone()).collect::<Vec<_>>(),
        starts[..12]
            .iter()
            .map(|c| c.1.cwd.clone())
            .collect::<Vec<_>>()
    );
    // One cached repository scope suppresses its later directories, even when
    // the newest directory's start has already been sent.
    feed.remember_scopes(
        starts
            .iter()
            .map(|s| (s.1.cwd.clone().unwrap(), "one-scope".into()))
            .collect(),
    );
    assert_eq!(
        select_candidates(&feed, &roots, &support, "dest", deadline).len(),
        1
    );
    let cwd = starts[0].1.cwd.as_ref().unwrap();
    write_json_atomic(
        &upload_cache_path(&support, &sha256_hex(&[cwd])),
        &UploadCacheEntry {
            identity: "dest".into(),
            request_sha256: "h".into(),
            posted_at: "2026-10-18T08:00:00Z".into(),
            started_at: starts[0].1.started_at,
        },
        JsonCacheKind::CodexPreludeFootprint,
    );
    assert!(select_candidates(&feed, &roots, &support, "dest", deadline).is_empty());
    let missing = Arc::new(CodexPreludeFeed::default());
    let view = fixture_view(&dir.join("missing-start"), DeliveryMode::Full, 0);
    deliver(
        &missing,
        &roots,
        view,
        &[meta(json!({"cwd":cwd})), usage(9)],
        DeliveryEnd::Complete,
    );
    let chosen = select_candidates(&missing, &roots, &support, "other", deadline);
    assert_eq!(chosen.len(), 1);
    assert_eq!(chosen[0].0.started_at, None);
    assert!(
        request_json(&chosen[0].0, &dir, Path::new(cwd)).is_none(),
        "mtime is ranking only"
    );
}

#[test]
fn callback_skip_mtime_scope_pruning_and_monotonic_end_guards() {
    let dir = ScratchDir::new("prelude-skips");
    let roots = [dir.join("sessions")];
    let feed = Arc::new(CodexPreludeFeed::default());
    let view = fixture_view(&dir.join("fixture"), DeliveryMode::Full, 0);
    let rows = [meta(json!({})), usage(9)];
    deliver(&feed, &roots, view, &rows, DeliveryEnd::Complete);
    let later = view.mtime.unwrap() + Duration::from_secs(1);
    let unchanged = FileView {
        mode: DeliveryMode::Unchanged,
        mtime: Some(later),
        ..view
    };
    assert_eq!(
        deliver(&feed, &roots, unchanged, &[], DeliveryEnd::Complete).0,
        Want::Skip
    );
    assert_eq!(feed.snapshot(SystemTime::now()).0[0].4, later);
    feed.remember_scopes(vec![("/absent".into(), "scope".into())]);
    assert!(feed.snapshot(SystemTime::now()).1.is_empty());
    let wrong_source = FileView {
        source: SnapshotSource::Pi,
        ..view
    };
    assert_eq!(
        deliver(&feed, &roots, wrong_source, &rows, DeliveryEnd::Complete).0,
        Want::Skip
    );
    let mut observer = feed.observer(&roots);
    assert_eq!(observer.begin(&view), Want::Lines);
    observer.line(
        &view,
        &PhysicalLine {
            end: 0,
            value: Some(&rows[0]),
        },
    );
    observer.end(&view, &DeliveryEnd::Complete);
    assert!(feed.snapshot(SystemTime::now()).0.is_empty());
    assert_eq!(metric(&feed, "codex_prelude_gap_dropped"), 1);
}

#[cfg(unix)]
#[test]
fn root_alias_snapshot_keeps_the_configured_codex_home() {
    let dir = ScratchDir::new("prelude-root-alias-home");
    let home = dir.join("home");
    let real = dir.join("elsewhere");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&real).unwrap();
    let root = home.join("sessions");
    std::os::unix::fs::symlink(&real, &root).unwrap();
    let feed = Arc::new(CodexPreludeFeed::default());
    let roots = [root.clone()];
    let mut observer = feed.observer(&roots);
    assert_eq!(
        observer.root_ordinal(&fs::canonicalize(&real).unwrap(), &roots),
        Some(0)
    );
    let view = fixture_view(&dir.join("fixture"), DeliveryMode::Full, 0);
    assert_eq!(observer.begin(&view), Want::Lines);
    let m = meta(json!({}));
    let u = usage(3);
    observer.line(
        &view,
        &PhysicalLine {
            end: 100,
            value: Some(&m),
        },
    );
    observer.line(
        &view,
        &PhysicalLine {
            end: 200,
            value: Some(&u),
        },
    );
    observer.end(&view, &DeliveryEnd::Complete);
    assert_eq!(feed.snapshot(SystemTime::now()).0[0].2, home);
    assert_eq!(metric(&feed, "root_missing"), 0);
}

#[test]
fn index_survives_swap_removal_and_replacement_order() {
    let dir = ScratchDir::new("prelude-index");
    let roots = [dir.join("sessions")];
    let feed = Arc::new(CodexPreludeFeed::default());
    let mut views = Vec::new();
    for i in 0..32 {
        let view = fixture_view(&dir.join(format!("file{i}")), DeliveryMode::Full, 0);
        deliver(
            &feed,
            &roots,
            view,
            &[meta(json!({"cwd":format!("/cwd/{i}")})), usage(i + 1)],
            DeliveryEnd::Complete,
        );
        views.push(view);
    }
    for i in (0..32).rev() {
        deliver(
            &feed,
            &roots,
            views[i],
            &[
                meta(json!({"cwd":format!("/new/{i}")})),
                usage(i as u64 + 100),
            ],
            DeliveryEnd::Complete,
        );
        assert_eq!(metric(&feed, "feed_files"), 32);
    }
    let done = feed.snapshot(SystemTime::now()).0;
    assert_eq!(done.len(), 32);
    for (i, view) in views.iter().enumerate().take(32) {
        let p = &done.iter().find(|s| s.0 == view.object).unwrap().1;
        assert_eq!(p.cwd, Some(format!("/new/{i}")));
        assert_eq!(p.first_input_tokens, Some(i as u64 + 100));
    }
}

/// The existing probe intercepts OwnedJsonlParser's first acquisition step,
/// not arbitrary File::open. Missing source files additionally make a former
/// uploader re-read unable to reproduce the nonempty selected request.
#[test]
fn uploader_selection_and_request_do_not_acquire_sources_after_eviction_or_feed_restart() {
    use crate::snapshots::{
        scan_source_roots, terminal_contract_retry::source_acquisitions, ScanIndex,
    };
    let dir = ScratchDir::new("prelude-uploader-no-acquisition");
    let sessions = dir.join("sessions");
    fs::create_dir(&sessions).unwrap();
    let roots = [sessions.clone()];
    let support = ScratchDir::new("prelude-no-acquisition-support");
    let path =
        sessions.join("rollout-2026-10-07T10-00-00-019fa111-2222-7333-8444-555555555555.jsonl");
    let rows = [
        meta(
            json!({"id":"019fa111-2222-7333-8444-555555555555", "cwd":dir.to_path_buf(), "timestamp":"2026-10-07T10:00:00Z"}),
        ),
        usage(17),
    ];
    fs::write(&path, rollout(&rows)).unwrap();
    let mut full = fixture_view(&path, DeliveryMode::Full, 0);
    full.mtime = Some(SystemTime::now() - Duration::from_secs(3600));
    let feed = Arc::new(CodexPreludeFeed::default());
    assert_eq!(
        deliver(&feed, &roots, full, &rows, DeliveryEnd::Complete).0,
        Want::Lines
    );
    assert_eq!(feed.done_for_test().len(), 1);
    let (scan, acquisitions) = source_acquisitions(|| {
        scan_source_roots(
            SnapshotSource::Codex,
            &roots,
            &mut ScanIndex::default(),
            "2026-10-07T12:00:00Z",
            14,
        )
        .unwrap()
    });
    assert_eq!(scan.scanned_file_count, 1);
    assert_eq!(acquisitions.get(&path), Some(&1), "probe positive control");
    let select = |feed: &CodexPreludeFeed| {
        source_acquisitions(|| {
            select_candidates(
                feed,
                &roots,
                &support,
                "dest",
                Instant::now() + Duration::from_secs(60),
            )
        })
    };
    let (chosen, acquired) = select(&feed);
    assert_eq!(chosen.len(), 1);
    assert!(acquired.is_empty());
    assert!(!request_json(&chosen[0].0, &dir, &dir).unwrap().is_empty());
    let pending = [
        meta(json!({})),
        json!({"type":"world_state","payload":{"state":{
        "agents_md":{"text":"a".repeat(128*1024)}}}}),
        skills_message(&longest_listing()),
    ];
    for i in 0..48 {
        let view = fixture_view(&dir.join(format!("pressure{i}")), DeliveryMode::Full, 0);
        deliver(&feed, &roots, view, &pending, DeliveryEnd::Complete);
    }
    assert!(metric(&feed, "evicted") > 0);
    assert!(feed.done_for_test().is_empty(), "original Done was evicted");
    let (chosen, acquired) = select(&feed);
    assert!(chosen.is_empty());
    assert!(acquired.is_empty());
    let restarted = CodexPreludeFeed::default(); // Feed-only warm-RAM reset.
    let (chosen, acquired) = select(&restarted);
    assert!(chosen.is_empty());
    assert!(acquired.is_empty());
    assert_eq!(
        deliver(&feed, &roots, full, &rows, DeliveryEnd::Complete).0,
        Want::Lines
    );
    fs::remove_file(&path).unwrap();
    assert!(!path.exists());
    let state_dir = support.join(STATE_DIR);
    fs::create_dir(&state_dir).unwrap();
    let stale_index = state_dir.join("index.json");
    let stale_bytes = b"invalid legacy index";
    let cache = upload_cache_path(&support, &sha256_hex(&[dir.to_str().unwrap()]));
    let select_request_and_check_watermark = || {
        let mut entry = UploadCacheEntry {
            identity: "dest".into(),
            request_sha256: String::new(),
            posted_at: String::new(),
            started_at: None,
        };
        write_json_atomic(&cache, &entry, JsonCacheKind::CodexPreludeFootprint);
        let ((chosen, bytes), acquired) = source_acquisitions(|| {
            let chosen = select_candidates(
                &feed,
                &roots,
                &support,
                "dest",
                Instant::now() + Duration::from_secs(60),
            );
            assert_eq!(chosen.len(), 1);
            let bytes = request_json(&chosen[0].0, &dir, &dir).unwrap();
            (chosen, bytes)
        });
        assert_eq!(chosen[0].0.first_input_tokens, Some(17));
        assert!(!bytes.is_empty());
        assert!(acquired.is_empty());
        entry.started_at = Some(chosen[0].0.started_at.unwrap());
        write_json_atomic(&cache, &entry, JsonCacheKind::CodexPreludeFootprint);
        let (chosen, acquired) = select(&feed);
        assert!(acquired.is_empty());
        (bytes, chosen.is_empty())
    };
    let baseline = select_request_and_check_watermark();
    assert!(baseline.1);
    fs::write(&stale_index, stale_bytes).unwrap();
    assert_eq!(select_request_and_check_watermark(), baseline);

    fs::write(state_dir.join("disabled"), b"").unwrap();
    let ((), acquired) = source_acquisitions(|| harvest_once(&dir, &support, &feed).unwrap());
    assert!(acquired.is_empty());
    assert_eq!(fs::read(&stale_index).unwrap(), stale_bytes);
}

#[test]
fn prelude_fact_pads_shorter_block_arrays_and_refuses_longer_arrays() {
    use crate::durable_tail_codec::{Dec, Durable, Enc, GrownArray};
    let mut parser = CodexPreludeParser::default();
    parser.prelude.block_chars = std::array::from_fn(|n| 1000 + n as u64);
    let fact = Enc::count_write(1 << 20, |e| parser.put_fact(e)).unwrap();
    let array = Enc::count_write(1 << 20, |e| parser.prelude.block_chars.put_grown(e)).unwrap();
    let positions: Vec<_> = fact
        .windows(array.len())
        .enumerate()
        .filter_map(|(at, bytes)| (bytes == array).then_some(at))
        .collect();
    assert_eq!(positions.len(), 1);
    let at = positions[0];
    for len in [BLOCK_KINDS - 1, BLOCK_KINDS + 1] {
        let replacement = Enc::count_write(1 << 20, |e| {
            e.varint(len as u64)?;
            for n in 0..len {
                (1000 + n as u64).put(e)?;
            }
            Ok(())
        })
        .unwrap();
        let edited = [&fact[..at], &replacement, &fact[at + array.len()..]].concat();
        let mut d = Dec::new(&edited);
        if len < BLOCK_KINDS {
            let restored = CodexPreludeParser::take_fact(&mut d).unwrap();
            d.finish().unwrap();
            assert_eq!(
                &restored.prelude.block_chars[..len],
                &parser.prelude.block_chars[..len]
            );
            assert_eq!(restored.prelude.block_chars[len], 0);
        } else {
            assert!(CodexPreludeParser::take_fact(&mut d).is_err());
        }
    }
}

/// [regress] Ownership of the deferred block follows the request-1 proof and
/// does not depend on a session item being available to the footprint upload.
/// A repeated footprint of the same composition has the same content digest.
#[test]
fn measured_deferred_block_has_one_owner_and_a_stable_footprint_digest() {
    let workspace = ScratchDir::new("codex-deferred-footprint");
    let codex_home = ScratchDir::new("codex-deferred-home");
    let block = "<tools>\nDeferred tool namespaces:\n- mcp__docs: Find 🗂\n</tools>";
    let mut prelude = CodexPrelude {
        cwd: Some(workspace.to_string_lossy().into_owned()),
        complete: true,
        started_at: Some(1_792_310_400),
        first_input_tokens: Some(800),
        context_window: Some(8_000),
        base_instructions_chars: 77,
        other_harness_chars: 32,
        world_state_seen: true,
        ..CodexPrelude::default()
    };
    note_message(
        &mut prelude,
        &json!({"content":[{"type":"input_text","text":block}],
            "internal_chat_message_metadata_passthrough":{"content_item_kinds":["tools.deferred_namespaces"]}}),
        |_, _| {},
    );
    let deferred = char_count(block);
    assert_eq!(prelude.chars(BlockKind::DeferredTools), deferred);
    prelude.input_closed = true;

    for policy in [
        SnapshotUploadPolicy::MOST_PRIVATE,
        SnapshotUploadPolicy::default(),
    ] {
        let build = |prelude| {
            let mut request = build_request(RequestInputs {
                login: None,
                prelude,
                skill_tokens: None,
                workspace: &workspace,
                identity: resolve_repository_identity(&workspace, policy.workspace()),
                machine_id: "test",
                labels_enabled: policy.workspace(),
                codex_home: &codex_home,
                home: &codex_home,
                salt: None,
            })
            .unwrap();
            filter_footprint(
                &mut request,
                FootprintRules {
                    policy,
                    names_withheld: false,
                    codex_skill_list: false,
                },
            );
            request
        };
        // Recreate the old System value without copying the retired formula.
        let mut previous = prelude.clone();
        previous.blocks_incomplete = true;
        let old = build(&previous);
        let corrected = build(&prelude);
        assert_eq!(corrected.categories[0].tokens, 109);
        assert_eq!(
            old.categories[0].tokens - corrected.categories[0].tokens,
            deferred
        );
        assert_ne!(old.config_hash, corrected.config_hash);
        let mut another_start = prelude.clone();
        another_start.started_at = Some(1_792_310_401);
        let next = build(&another_start);
        assert_eq!(corrected.config_hash, next.config_hash);
        assert_eq!(
            request_content_hash_for_request(&corrected).unwrap(),
            request_content_hash_for_request(&next).unwrap(),
        );
    }
}

/// [off=main] Only the live contract adds a complete home block. Neither
/// the configuration identity nor the upload decision depends on it.
#[test]
fn login_fields_on_the_prelude_wire() {
    use crate::agent_status::CodexHomeBinding;
    use crate::snapshot_client::decode_activity_hint;
    use crate::snapshot_roots::folders::codex_folders;

    let home = ScratchDir::new("footprint-login");
    let slot = format!("codex_slot_{}", "a".repeat(32));
    let dir = home.join(&slot).join("home");
    fs::create_dir_all(&dir).unwrap();
    let auth = dir.join("auth.json");
    fs::write(&auth, "{}").unwrap();
    let bindings = [CodexHomeBinding {
        home: dir.clone(),
        account_identifier_hash: "b".repeat(64),
        workspace_identifier_hash: "c".repeat(64),
        auth_modified_at: fs::metadata(&auth).unwrap().modified().unwrap(),
    }];
    let folders = codex_folders(&home, std::iter::once(Ok((slot.clone(), dir.clone()))))
        .collect::<Result<Vec<_>>>()
        .unwrap();
    let root = home.join("repo");
    fs::create_dir_all(root.join(".claude")).unwrap();
    fs::write(root.join(".claude/CLAUDE.md"), "nested").unwrap();
    fs::write(root.join("CLAUDE.md"), "root").unwrap();
    let config = r#"project_doc_fallback_filenames = ["CLAUDE.md"]"#.parse().unwrap();
    let prelude = CodexPrelude {
        started_at: Some(1_792_310_400),
        context_window: Some(200_000),
        ..Default::default()
    };
    let base = build_request(RequestInputs {
        login: None,
        prelude: &prelude,
        skill_tokens: None,
        workspace: &root,
        identity: resolve_repository_identity(&root, false),
        machine_id: "fixture",
        labels_enabled: false,
        codex_home: &dir,
        home: &home,
        salt: None,
    })
    .unwrap();
    let measure = |labels, document: Option<&DocumentMut>, path: &Path| {
        login::Capture {
            folders: &folders,
            shared_root: false,
            labels,
        }
        .measure(document, &root, &home, path, |path| {
            login::verified_pair(&bindings, path)
        })
    };
    let contract = json!("codex_footprint_login.v1");
    assert!(serde_json::to_value(&base)
        .unwrap()
        .get("root_agents_md_bytes")
        .is_none());
    for (version, labels, enabled) in [
        (Value::Null, true, false),
        (json!(true), true, false),
        (json!("codex_footprint_login.v2"), true, false),
        (contract.clone(), false, true),
        (contract, true, true),
    ] {
        let hint = decode_activity_hint(json!({
            "source":"codex", "server_time":"2026-01-01T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"2026-01-01T00:05:00Z",
            "workspace_labels_enabled":labels, "codex_footprint_login_contract":version
        }))
        .unwrap();
        let mut body = base.clone();
        if hint.codex_footprint_login_enabled {
            body.codex_login = measure(
                SnapshotUploadPolicy::from_hint(&hint).names(),
                Some(&config),
                &dir,
            );
        }
        let cached = serde_json::to_value(hint).unwrap();
        assert!(cached.get("codex_footprint_login_enabled").is_none());
        assert!(cached.get("codex_footprint_login_contract").is_none());
        assert_eq!(
            request_content_hash_for_request(&base).unwrap(),
            request_content_hash_for_request(&body).unwrap()
        );
        if !enabled {
            assert_eq!(
                serde_json::to_vec(&body).unwrap(),
                serde_json::to_vec(&base).unwrap()
            );
            continue;
        }
        let mut expected = serde_json::to_value(&base).unwrap();
        expected["config_root_id"] = json!(slot);
        expected["fallback_reads_claude_md"] = json!(true);
        expected["root_claude_md_bytes"] =
            json!({"CLAUDE.md":4,".claude/CLAUDE.md":6,"CLAUDE.local.md":0});
        expected["root_agents_md_bytes"] = json!({"AGENTS.md":0,"AGENTS.override.md":0});
        if labels {
            expected["home_label"] = json!(format!("~/{slot}/home"));
            expected["account_identifier_hash"] = json!("b".repeat(64));
            expected["organization_identifier_hash"] = json!("c".repeat(64));
        }
        assert_eq!(serde_json::to_value(body).unwrap(), expected);
    }
    let empty = DocumentMut::new();
    let default = serde_json::to_value(measure(true, Some(&empty), &home.join(".codex"))).unwrap();
    assert_eq!(default["config_root_id"], "default");
    assert_eq!(default["fallback_reads_claude_md"], false);
    assert!(default.get("account_identifier_hash").is_none());
    let invalid = "project_doc_fallback_filenames = [1]".parse().unwrap();
    assert!(measure(true, Some(&invalid), &dir).is_none());
    assert!(measure(true, None, &dir).is_none());
    assert!(measure(true, Some(&config), &home.join("process")).is_none());
    fs::remove_file(auth).unwrap();
    let stale = serde_json::to_value(measure(true, Some(&config), &dir)).unwrap();
    assert!(stale.get("account_identifier_hash").is_none());
    assert!(stale.get("organization_identifier_hash").is_none());
    std::os::unix::fs::symlink("CLAUDE.md", root.join("CLAUDE.local.md")).unwrap();
    assert!(measure(true, Some(&config), &dir).is_none());
}

fn candidate_request(
    home: &Path,
    candidate: &Candidate,
    folders: Option<&[crate::snapshot_roots::folders::Folder]>,
) -> ContextFootprintIngestRequest {
    let (prelude, workspace, codex_home, tokens, shared_root) = candidate;
    build_request(RequestInputs {
        login: folders.map(|folders| login::Capture {
            folders,
            labels: false,
            shared_root: *shared_root,
        }),
        prelude,
        skill_tokens: Some(tokens),
        workspace,
        identity: resolve_repository_identity(workspace, false),
        machine_id: "fixture",
        labels_enabled: false,
        codex_home,
        home,
        salt: None,
    })
    .unwrap()
}

/// [behaviour] A rejected footprint gets one POST and remains eligible next pass.
#[test]
fn rejected_login_footprint_keeps_start_eligible() {
    use crate::snapshot_roots::folders::codex_folders;
    let home = ScratchDir::canonical("prelude-rejected");
    let default = home.join(".codex");
    crate::test_scratch::create_private_dir(&default).unwrap();
    crate::test_scratch::write_private_file(default.join("config.toml"), "");
    let roots = [default.join("sessions")];
    fs::create_dir(&roots[0]).unwrap();
    let feed = Arc::new(CodexPreludeFeed::default());
    let rows = [
        meta(json!({"cwd":home.to_path_buf(),"timestamp":"2026-10-18T08:00:00Z"})),
        json!({"type":"world_state","payload":{"state":{"agents_md":{"text":"rules"}}}}),
        usage(7),
    ];
    write_rollout(&feed, &roots, &roots[0], "rollout.jsonl", &rows);
    let select = || select_candidates(&feed, &roots, &home, "dest", Instant::now() + CYCLE_BUDGET);
    let chosen = select();
    assert_eq!(chosen.len(), 1);
    let folders = codex_folders(&home, std::iter::empty())
        .collect::<Result<Vec<_>>>()
        .unwrap();
    let mut request = candidate_request(&home, &chosen[0], Some(&folders));
    let wire = serde_json::to_value(&request).unwrap();
    assert_eq!(
        wire["root_agents_md_bytes"],
        json!({"AGENTS.md":0,"AGENTS.override.md":0})
    );
    let rules = FootprintRules {
        policy: Default::default(),
        names_withheld: false,
        codex_skill_list: false,
    };
    // The recording server checks the body and asserts no second connection was queued.
    let error = crate::snapshot_client::exchange_json_upload(
        "context-footprint/snapshot",
        &serde_json::to_vec(&wire).unwrap(),
        true,
        422,
        "{}",
        |client| {
            upload_if_changed(
                client,
                "synthetic-relay",
                &home,
                "dest",
                &mut request,
                rules,
                chosen[0].0.started_at,
            )
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("HTTP 422"));
    assert!(!upload_cache_path(&home, &request.workspace_hash).exists());
    assert_eq!(select(), chosen);
}

/// [regress] Only a unique home and the workspace's own project can add
/// login facts. Shared roots still select the first home for the base request.
#[test]
fn login_facts_require_an_unambiguous_home_and_matching_project() {
    use crate::snapshot_roots::folders::codex_folders;
    use std::os::unix::fs::{symlink, PermissionsExt};

    let home = ScratchDir::canonical("prelude-login-roots");
    let default = home.join(".codex");
    let slot = home.join("slot");
    let sessions = default.join("sessions");
    let archive = default.join("archived_sessions");
    let shared = slot.join("sessions");
    let project = home.join("project");
    let other = home.join("other");
    let workspace = project.join("sub");
    crate::test_scratch::create_private_dir(&default).unwrap();
    for dir in [
        &sessions,
        &slot,
        &workspace,
        &project.join(".git"),
        &other.join(".git"),
    ] {
        fs::create_dir_all(dir).unwrap();
    }
    symlink(&sessions, &archive).unwrap();
    symlink(&sessions, &shared).unwrap();
    fs::write(
        default.join("config.toml"),
        "project_doc_fallback_filenames = []",
    )
    .unwrap();
    fs::set_permissions(
        default.join("config.toml"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(project.join("CLAUDE.md"), "abc").unwrap();
    fs::write(project.join("AGENTS.override.md"), "override").unwrap();
    fs::write(other.join("CLAUDE.md"), "unrelated").unwrap();
    let folders = codex_folders(
        &home,
        std::iter::once(Ok((format!("codex_slot_{}", "a".repeat(32)), slot))),
    )
    .collect::<Result<Vec<_>>>()
    .unwrap();

    for (alias, directory, expected) in [
        (&archive, &project, true),
        (&shared, &project, false),
        (&archive, &other, false),
    ] {
        let roots = [sessions.clone(), alias.clone()];
        let feed = Arc::new(CodexPreludeFeed::default());
        let rows = [
            meta(json!({"cwd":workspace,"timestamp":"2026-10-18T08:00:00Z"})),
            json!({"type":"world_state","payload":{"state":{"agents_md":{"directory":directory,"text":"rules"}}}}),
            usage(7),
        ];
        write_rollout(&feed, &roots, &sessions, "rollout.jsonl", &rows);
        let candidate = select_candidates(
            &feed,
            &roots,
            &home.join("support"),
            "dest",
            Instant::now() + Duration::from_secs(60),
        )
        .pop()
        .unwrap();
        assert_eq!(candidate.2, default);
        assert_eq!(candidate.1, workspace);
        let capture = || candidate_request(&home, &candidate, Some(&folders));
        let mut request = capture();
        let facts = request.codex_login.take();
        assert_eq!(facts.is_some(), expected);
        if expected {
            let mut wire = serde_json::to_value(facts).unwrap();
            assert_eq!(wire["root_claude_md_bytes"]["CLAUDE.md"], 3);
            assert_eq!(
                wire["root_agents_md_bytes"],
                json!({"AGENTS.md":0,"AGENTS.override.md":8})
            );
            let agents = project.join("AGENTS.md");
            for linked in [false, true] {
                if linked {
                    symlink("CLAUDE.md", &agents).unwrap();
                    wire.as_object_mut().unwrap().remove("root_agents_md_bytes");
                } else {
                    fs::write(&agents, "rules").unwrap();
                    wire["root_agents_md_bytes"]["AGENTS.md"] = json!(5);
                }
                assert_eq!(serde_json::to_value(capture().codex_login).unwrap(), wire);
                fs::remove_file(&agents).unwrap();
            }
        }
        assert_eq!(request, candidate_request(&home, &candidate, None));
    }
}

#[test]
fn appended_roots_cannot_displace_default_or_slot_preludes() {
    use crate::snapshot_roots::confirmed::{Registry, Scope};
    let dir = ScratchDir::canonical("prelude-long-roots");
    let feed = Arc::new(CodexPreludeFeed::default());
    let source = SnapshotSource::Codex;
    let mut db = Registry::load(&dir).unwrap();
    let mut roots = vec![dir.join(".codex/sessions"), dir.join("slot/sessions")];
    for n in 0..10 {
        let home = dir
            .join(n.to_string())
            .join("a".repeat(190))
            .join("b".repeat(190))
            .join("c".repeat(120));
        for tree in ["sessions", "archived_sessions"] {
            fs::create_dir_all(home.join(tree)).unwrap();
        }
        db.add(&dir, source, &home).unwrap();
    }
    db.save(&dir).unwrap();
    let scope = Scope::capture(&dir, &dir, source).unwrap();
    scope.append(&mut roots);
    assert!(roots.iter().map(|r| r.as_os_str().len() * 2).sum::<usize>() > 16 * 1024);
    let mut observer = feed.observer_for_folders(&roots, 2, Some(&scope));
    for i in [0, 1, roots.len() - 1] {
        let mut view = fixture_view(&dir.join(format!("file{i}")), DeliveryMode::Full, 0);
        view.root = observer.root_ordinal(&roots[i], &roots);
        assert_eq!(observer.begin_in_roots(&view, &roots), Want::Lines);
        for (n, row) in [meta(json!({})), usage(3)].iter().enumerate() {
            observer.line(
                &view,
                &PhysicalLine {
                    end: n as u64 + 1,
                    value: Some(row),
                },
            );
        }
        observer.end(&view, &DeliveryEnd::Complete);
    }
    let starts = feed.snapshot(SystemTime::now()).0;
    assert_eq!(starts.len(), 3);
    assert_eq!(starts.iter().filter(|s| s.6.is_some()).count(), 1);
}

/// [privacy] A path the receiver refuses is left out. The row and its size stay.
#[test]
fn a_file_with_a_key_shape_goes_without_its_path() {
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}p_{}", "gh", "kV7q".repeat(5));
    let item = |path: &str| {
        sized_item(
            "AGENTS.md",
            "Project",
            Some(path),
            b"some rules",
            Some(10),
            false,
            None,
        )
    };
    let mut expected = item("docs/AGENTS.md");
    assert_eq!(expected.relative_path.as_deref(), Some("docs/AGENTS.md"));
    expected.relative_path = None;
    for folder in [shaped.as_str(), "otel_feed"] {
        assert_eq!(item(&format!("{folder}/AGENTS.md")), expected, "{folder}");
    }
}
