//! Names and paths that stay off a footprint.
use super::*;

/// [privacy] A footprint goes without the names, paths and labels that hold the
/// shape of a key, once, and then stays quiet. One without such a name is the
/// same as before.
#[test]
fn a_footprint_name_with_a_key_shape_is_left_out_and_sent_once() {
    use crate::key_shapes::without_the_rule;
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}p_{}", "gh", "kV7q".repeat(5));
    let markdown = |name: &str| {
        format!(
            "**Model:** claude\n**Tokens:** 10k / 200k (5%)\n\n\
             ### Estimated usage by category\n| Category | Tokens | Percentage |\n|---|---:|---:|\n\
             | MCP tools | 1k | 0.5% |\n\n\
             ### Memory Files\n| Type | Path | Tokens |\n|---|---|---:|\n\
             | Project | CLAUDE.md | 1k |\n| Project | {name}/CLAUDE.md | 2k |\n\n\
             ### Skills\n| Skill | Source | Tokens |\n|---|---|---:|\n\
             | review | project | 1k |\n| {name} | project | 2k |\n\n\
             ### Custom Agents\n| Agent Type | Source | Tokens |\n|---|---|---:|\n\
             | reviewer | global | 1k |\n| {name} | global | 2k |\n\n\
             ### MCP Tools\n| Tool | Server | Tokens |\n|---|---|---:|\n\
             | list | docs | 1k |\n| {name} | docs | 2k |\n| read | {name} | 3k |\n"
        )
    };
    let request = |name: &str| {
        let parsed = parse_context_markdown(&markdown(name)).expect("parse");
        let mut request = sample_request();
        request.categories = parsed.categories;
        request.memory_files = parsed.memory_files;
        request.skills = parsed.skills;
        request.custom_agents = parsed.custom_agents;
        request.mcp_tools = parsed.mcp_tools;
        request.workspace_label = workspace_label(Path::new(&format!("/work/{name}")));
        request
    };
    assert_eq!(request("plain"), without_the_rule(|| request("plain")));

    let (before, mut after) = (without_the_rule(|| request(&shaped)), request(&shaped));
    assert_eq!(after.categories, before.categories);
    assert_eq!((before.skills.len(), after.skills.len()), (2, 1));
    assert_eq!(
        (before.custom_agents.len(), after.custom_agents.len()),
        (2, 1)
    );
    assert_eq!((before.mcp_tools.len(), after.mcp_tools.len()), (3, 1));
    assert_eq!(after.workspace_label, None);
    let paths = |request: &ContextFootprintIngestRequest| -> Vec<_> {
        (request.memory_files.iter())
            .map(|file| (file.relative_path.clone(), file.tokens))
            .collect()
    };
    assert_eq!(paths(&after).first(), paths(&before).first());

    let support = temp_dir("footprint-name-shape");
    let rules = || FootprintRules {
        policy: Default::default(),
        names_withheld: false,
        codex_skill_list: false,
    };
    let sent = |client: &SnapshotApiClient, request: &mut ContextFootprintIngestRequest| {
        let token = || Ok("synthetic-relay".to_string());
        upload_if_changed(
            client,
            &token,
            &|| true,
            &support,
            "destination",
            request,
            rules(),
        )
        .expect("upload")
    };
    for (mut request, holds) in [(before, true), (after.clone(), false)] {
        let (client, server) =
            crate::snapshot_client::config_upload_backend(r#"{"accepted":true}"#);
        assert!(sent(&client, &mut request));
        assert_eq!(server.join().unwrap().contains(&shaped), holds);
    }
    // Nothing listens here: a third upload would fail.
    let nowhere = SnapshotApiClient::new("http://127.0.0.1:9".to_owned());
    assert!(!sent(&nowhere, &mut after));
    fs::remove_dir_all(support).unwrap();
}

/// [privacy] A key that starts in the server's name and ends in the tool's.
#[test]
fn a_row_with_a_key_across_server_and_tool_is_left_out() {
    let front = format!("{}p_{}", "gh", "kV7q".repeat(2));
    let row = |tool: &str, server: &str| {
        parse_mcp_tool_row(&[tool, server, "1k"].map(str::to_string)).is_some()
    };
    assert!(row("list", "docs") && row("mcp__docs__list", "docs") && row("list", &front));
    assert!(!row(&"kV7q".repeat(2), &front));
}

/// [privacy] What the cut leaves is checked too: its new end can read like a key.
#[test]
fn a_cut_never_leaves_a_text_that_reads_like_a_key() {
    let aws = format!("{} {}IA{}B", "x".repeat(43), "AK", "7Q2M".repeat(4));
    let otel = format!("{}otel_exporter", "x".repeat(59));
    for text in [aws, otel] {
        assert_eq!(safe_text(&text, 128).as_deref(), Some(text.as_str()));
        assert_eq!(safe_text(&text, 64), None);
        assert_eq!(safe_text(&text, 40), Some("x".repeat(40)));
    }
}

/// [privacy] The whole text is checked, also what the cut leaves out. A name
/// that is only saved keeps its text.
#[test]
fn a_text_is_checked_before_its_cut() {
    let shaped = format!("{}p_{}", "gh", "kV7q".repeat(5));
    let text = format!("notes  about {shaped}");
    assert_eq!(safe_text(&text, 11), None);
    assert_eq!(saved_text(&text, 11).as_deref(), Some("notes about"));
    assert_eq!(
        safe_text("notes  about it", 11).as_deref(),
        Some("notes about")
    );
}

/// [regress] One path the server refuses is left out, so its scan goes up. A cut
/// can make one too.
#[test]
fn a_path_the_server_refuses_is_left_out() {
    let cut = format!("{}/..drafts/AGENTS.md", "x".repeat(509));
    let cut_at_a_space = format!("{}/.. drafts/AGENTS.md", "x".repeat(508));
    for path in [
        " ~drafts/AGENTS.md",
        "a:/AGENTS.md",
        "a:\\AGENTS.md",
        "\\AGENTS.md",
        "a/../AGENTS.md",
        "a\\..\\AGENTS.md",
        &cut,
        &cut_at_a_space,
    ] {
        assert_eq!(safe_relative_path(path), None, "{path}");
    }
    for path in [
        "..drafts/AGENTS.md",
        "a/~drafts/AGENTS.md",
        "a..b/AGENTS.md",
    ] {
        assert_eq!(safe_relative_path(path).as_deref(), Some(path));
    }
}
