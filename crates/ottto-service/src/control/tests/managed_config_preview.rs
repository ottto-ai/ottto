fn preview_lines(preview: &serde_json::Value) -> Vec<String> {
    preview["lines"]
        .as_array()
        .expect("lines array")
        .iter()
        .map(|line| line.as_str().expect("line string").to_string())
        .collect()
}

fn codex_preview(body: &str) -> Vec<String> {
    preview_lines(&super::codex_managed_config_preview(Some(body)).expect("otel preview"))
}

fn claude_preview(env: &[(&str, &str)]) -> Vec<String> {
    let env: serde_json::Map<String, serde_json::Value> = env
        .iter()
        .map(|(key, value)| (key.to_string(), serde_json::Value::from(*value)))
        .collect();
    let body = serde_json::json!({ "env": env }).to_string();
    preview_lines(&super::claude_managed_config_preview(Some(&body)).expect("env preview"))
}

// Short values that no length rule could catch, assembled at runtime so the
// source holds no credential-shaped literal.
fn short_secret(tag: &str) -> String {
    format!("{tag}{}", "x7q9")
}

fn assert_hidden(lines: &[String], secrets: &[&String]) {
    let joined = lines.join("\n");
    for secret in secrets {
        assert!(
            !joined.contains(secret.as_str()),
            "leaked {secret}: {joined}"
        );
    }
}

#[test]
fn codex_otel_preview_shows_allowlisted_safe_settings() {
    let lines = codex_preview(concat!(
        "[profiles.work]\n",
        "model = \"kept-private\"\n",
        "[otel]\n",
        "environment = \"prod\"\n",
        "log_user_prompt = false\n",
        "trace_exporter = \"none\"\n",
        "metrics_exporter = 'otlp-http'\n",
        "[otel.exporter.\"otlp-http\"]\n",
        "endpoint = \"https://collector.example:4318/v1/logs\"\n",
        "protocol = \"binary\"\n",
        "[otel.exporter.otlp-grpc]\n",
        "endpoint = \"http://[::1]:4317\"\n",
    ));
    assert_eq!(
        lines,
        vec![
            "[otel]",
            "environment = …redacted…",
            "log_user_prompt = false",
            "trace_exporter = \"none\"",
            "metrics_exporter = 'otlp-http'",
            "[otel.exporter.\"otlp-http\"]",
            "endpoint = \"https://collector.example:4318/…\"",
            "protocol = \"binary\"",
            "[otel.exporter.otlp-grpc]",
            "endpoint = \"http://[::1]:4317\"",
        ]
    );
}

#[test]
fn codex_otel_preview_redacts_endpoints_inside_arrays_of_tables() {
    let endpoint = "https://collector.example:4318/v1";
    let padded = format!(
        "[[otel.exporter]] # {}\n[otel.exporter.\"otlp-http\"]",
        "x".repeat(240)
    );
    let long_path = format!(
        "[[otel.{}exporter]]\n[otel.exporter.\"otlp-http\"]",
        " ".repeat(240)
    );
    for headers in [
        "[[otel.exporter.\"otlp-http\"]]",
        "[[otel.exporter]]\n[otel.exporter.\"otlp-http\"]",
        "[[otel.\"export\\u0065r\"]]\n[profile]\n[otel.exporter.\"otlp-http\"]",
        padded.as_str(),
        long_path.as_str(),
    ] {
        let body = format!("{headers}\nendpoint = \"{endpoint}\"\n");
        assert_eq!(
            codex_preview(&body).last().unwrap(),
            "endpoint = …redacted…"
        );
    }
}

#[test]
fn codex_otel_preview_honors_bom_prefixed_table_scope() {
    let array = concat!(
        "\u{feff} \t[[otel.exporter]]\r\n",
        "\t[otel.exporter.\"otlp-http\"]\r\n",
        " \tendpoint = \"https://collector.example:4318/v1\"\r\n",
    );
    assert_eq!(
        codex_preview(array),
        vec![
            "[[otel.exporter]]",
            "[otel.exporter.\"otlp-http\"]",
            "endpoint = …redacted…",
        ]
    );

    let ordinary = concat!(
        "\u{feff}[profiles.work]\n",
        "otel . \"exporter_otlp_endpoint\" = \"https://collector.example:4318/v1\"\n",
        "[otel]\n",
        "log_user_prompt = true\n",
        "exporter . 'otlp-http' . protocol = 'binary'\n",
    );
    assert_eq!(
        codex_preview(ordinary),
        vec![
            "[otel]",
            "log_user_prompt = true",
            "exporter.'otlp-http'.protocol = 'binary'"
        ]
    );
}

#[test]
fn codex_otel_preview_masks_assignments_the_parser_rejects() {
    let endpoint = "https://collector.example:4318/v1";
    for declaration in [
        // An explicit header cannot reopen a table created by a dotted key.
        "otel.exporter.\"otlp-http\".protocol = \"binary\"",
        // A quoted key with a dot is distinct, but its unescaped and escaped
        // spellings denote the same key.
        "\"a.b\" = 1\n\"a\\u002eb\" = 2",
        // A header cannot extend a closed inline table.
        "otel.exporter = { otlp-http = { protocol = \"binary\" } }",
    ] {
        let body =
            format!("{declaration}\n[otel.exporter.\"otlp-http\"]\nendpoint = \"{endpoint}\"\n");
        assert_eq!(
            codex_preview(&body).last().map(String::as_str),
            Some("endpoint = …redacted…"),
            "{declaration}"
        );
    }
}

#[test]
fn codex_otel_preview_scopes_arrays_with_long_comments() {
    let comment = "é".repeat(120);
    let body = format!(
        concat!(
            "[[examples]] # {comment}\n",
            "[otel]\n",
            "log_user_prompt = true\n",
            "[[otel.exporter]] # {comment}\n",
            "[otel.exporter.\"otlp-http\"]\n",
            "endpoint = \"https://collector.example:4318/v1\"\n",
            "[otel.trace_exporter.\"otlp-http\"]\n",
            "endpoint = \"https://collector.example:4318/v1\"\n",
        ),
        comment = comment,
    );
    assert_eq!(
        codex_preview(&body),
        vec![
            "[otel]",
            "log_user_prompt = true",
            "[[otel.exporter]]",
            "[otel.exporter.\"otlp-http\"]",
            "endpoint = …redacted…",
            "[otel.trace_exporter.\"otlp-http\"]",
            "endpoint = \"https://collector.example:4318/…\"",
        ]
    );
}

#[test]
fn codex_otel_preview_redacts_values_of_unlisted_keys() {
    let inline_key = short_secret("inl");
    let tenant = short_secret("ten");
    let commented = short_secret("com");
    let lines = codex_preview(&format!(
        concat!(
            "[otel]\n",
            "exporter = {{ otlp-http = {{ endpoint = \"https://c.example/v1\", headers = {{ \"x-api-key\" = \"{inline_key}\" }} }} }}\n",
            "[otel.exporter.\"otlp-http\".headers]\n",
            "x-tenant = \"{tenant}\"\n",
            "# \"x-old-team\" = \"{commented}\"\n",
            "x-team = \"{tenant}\" # {commented}\n",
        ),
        inline_key = inline_key,
        tenant = tenant,
        commented = commented,
    ));
    assert_hidden(&lines, &[&inline_key, &tenant, &commented]);
    assert_eq!(
        lines,
        vec![
            "[otel]",
            "exporter = …redacted…",
            "[otel.exporter.\"otlp-http\".headers]",
            "\"…redacted…\" = …redacted…",
            "\"…redacted…\" = …redacted…",
        ]
    );
}

#[test]
fn codex_otel_preview_redacts_allowlisted_names_under_headers() {
    // Header names that equal an allowlisted setting, spelled through a
    // quoted, escaped or upper-case `headers` segment.
    let secret = short_secret("hdr");
    let lines = codex_preview(&format!(
        concat!(
            "[otel.exporter.\"otlp-grpc\"]\n",
            "headers.protocol = \"{secret}\"\n",
            "\"HEADERS\".environment = \"{secret}\"\n",
            "\"head\\u0065rs\".protocol = \"{secret}\"\n",
            "[otel.exporter.\"otlp-http\".'headers']\n",
            "endpoint = \"https://{secret}.example\"\n",
        ),
        secret = secret,
    ));
    assert_hidden(&lines, &[&secret]);
    assert_eq!(lines.len(), 6);
}

#[test]
fn codex_otel_preview_masks_multiline_values_whole() {
    let secret = short_secret("mlv");
    let lines = codex_preview(&format!(
        concat!(
            "[otel.exporter.\"otlp-grpc\"]\n",
            "headers = [\n",
            "  {{ \"x-honeycomb-team\" = \"{secret}\" }},\n",
            "]\n",
            "note = '\"\"\"' # \"\"\"\n",
            "description = \"\"\"\n",
            "protocol = \"{secret}\"\n",
            "quoted \\\"\"\" {secret}\n",
            "\"\"\"\n",
            "list = [\n",
            "  \"{secret}\", # ]\n",
            "]\n",
            "protocol = \"binary\"\n",
        ),
        secret = secret,
    ));
    assert_hidden(&lines, &[&secret]);
    assert_eq!(
        lines,
        vec![
            "[otel.exporter.\"otlp-grpc\"]",
            "headers = …redacted…",
            "…redacted…",
            "…redacted…",
            "\"…redacted…\" = …redacted…",
            "\"…redacted…\" = …redacted…",
            "…redacted…",
            "…redacted…",
            "…redacted…",
            "\"…redacted…\" = …redacted…",
            "…redacted…",
            "…redacted…",
            "protocol = \"binary\"",
        ]
    );
}

#[test]
fn codex_otel_preview_endpoint_masks_userinfo_and_drops_query_and_fragment() {
    let password = short_secret("pw");
    let signature = short_secret("sig");
    let long_label = "l".repeat(40);
    let endpoints = [
        (format!("https://alice:{password}@c.example/v1"), None),
        (format!("https://alice:a/{password}@c.example/v1"), None),
        (format!("https://alice:a?{password}@c.example"), None),
        (format!("https://alice:a#{password}@c.example:4318"), None),
        (format!("https://alice:{password}"), None),
        (format!("https://c.example/v1?token=team@{signature}"), None),
        (
            format!("https://c.example/v1/logs?sig={signature}"),
            Some("https://c.example/…".to_string()),
        ),
        (
            format!("https://c.example#{signature}"),
            Some("https://c.example/…".to_string()),
        ),
        // No scheme, an unsupported scheme, or an unparsed host.
        (format!("alice:{password}@c.example:4318"), None),
        (format!("alice:{password}://c.example"), None),
        (format!("ftp://c.example/{password}"), None),
        (format!("https://{password}"), None),
        ("https://[abcd]:4318".to_string(), None),
        (format!("https://[{signature}::1]:4318"), None),
        (format!("https://C.example/{password}"), None),
        (format!("https://c.example /{password}"), None),
        (format!("https://c.example/v1\\{password}@d.example"), None),
        // Supported shapes.
        (
            "grpcs://localhost:4317".to_string(),
            Some("grpcs://localhost:4317".to_string()),
        ),
        (
            "http://[::1]:4317/".to_string(),
            Some("http://[::1]:4317/".to_string()),
        ),
        (
            format!("https://{long_label}.c.example"),
            Some("https://…redacted….c.example".to_string()),
        ),
        (
            format!("https://{}.c.example", "m".repeat(32)),
            Some("https://…redacted….c.example".to_string()),
        ),
        (
            format!("https://{}.c.example", "s".repeat(31)),
            Some(format!("https://{}.c.example", "s".repeat(31))),
        ),
        (
            "https://192.0.2.7:4318".to_string(),
            Some("https://192.0.2.7:4318".to_string()),
        ),
    ];
    for (endpoint, expected) in endpoints {
        let lines = codex_preview(&format!(
            "[otel.exporter.\"otlp-http\"]\nendpoint = \"{endpoint}\"\n"
        ));
        assert_hidden(&lines, &[&password, &signature]);
        assert!(!lines[1].contains(&long_label), "{endpoint}");
        let expected = expected.map_or("endpoint = …redacted…".to_string(), |shown| {
            format!("endpoint = \"{shown}\"")
        });
        assert_eq!(lines[1], expected, "{endpoint}");
    }
    // A raw double quote in a literal string, and an escaped one.
    let literal = codex_preview(&format!(
        "[otel.exporter.\"otlp-http\"]\nendpoint = 'https://alice:a\"{password}@c.example'\n"
    ));
    assert_eq!(literal[1], "endpoint = …redacted…");
    let escaped = codex_preview(&format!(
        "[otel.exporter.\"otlp-http\"]\nendpoint = \"https://alice:a\\u0040{password}@c.example\"\n"
    ));
    assert_eq!(escaped[1], "endpoint = …redacted…");
    assert_hidden(&literal, &[&password]);
    assert_hidden(&escaped, &[&password]);
}

#[test]
fn previews_mask_endpoints_with_ambiguous_userinfo() {
    for userinfo in [
        "ops.example:41728/rest",
        "ops.example:41728?rest",
        "ops.example:41728#rest",
        "ops.example/rest",
        "ops.example?rest",
        "ops.team#1:secret",
        "ops.example#rest",
    ] {
        let endpoint = format!("https://{userinfo}@collector.example/v1");
        let codex = codex_preview(&format!(
            "[otel.exporter.\"otlp-http\"]\nendpoint = \"{endpoint}\"\n"
        ));
        assert_eq!(codex[1], "endpoint = …redacted…", "{userinfo}");
        let claude = claude_preview(&[("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", &endpoint)]);
        assert_eq!(
            claude,
            vec!["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT = …redacted…"],
            "{userinfo}"
        );
    }
}

#[test]
fn codex_otel_preview_has_no_relay_header_exemption_for_user_lines() {
    let password = short_secret("rly");
    let lines = codex_preview(&format!(
        concat!(
            "[otel]\n",
            "exporter = {{ otlp-http = {{ endpoint = \"https://bob:{password}@c.example/v1\", headers = {{ \"X-Ottto-Local-Relay\" = \"codex\" }} }} }}\n",
            "[otel.exporter.\"otlp-http\".headers]\n",
            "\"X-Ottto-Local-Relay\" = \"codex\"\n",
        ),
        password = password,
    ));
    assert_hidden(&lines, &[&password]);
    assert_eq!(
        lines,
        vec![
            "[otel]",
            "exporter = …redacted…",
            "[otel.exporter.\"otlp-http\".headers]",
            "\"…redacted…\" = …redacted…",
        ]
    );
}

#[test]
fn preview_masks_basic_credentials_in_allowlisted_settings() {
    let credential = short_secret("bas");
    let value = format!("Basic {credential}");
    let codex = codex_preview(&format!("[otel]\nenvironment = \"{value}\"\n"));
    assert_eq!(codex, vec!["[otel]", "environment = …redacted…"]);
    let claude = claude_preview(&[("OTEL_EXPORTER_OTLP_PROTOCOL", value.as_str())]);
    assert_eq!(claude, vec!["OTEL_EXPORTER_OTLP_PROTOCOL = …redacted…"]);
}

#[test]
fn preview_masks_password_assignments_in_allowlisted_settings() {
    let password = short_secret("pwd");
    let value = format!("password={password}");
    let codex = codex_preview(&format!("[otel]\nprotocol = \"{value}\"\n"));
    assert_eq!(codex, vec!["[otel]", "protocol = …redacted…"]);
    let claude = claude_preview(&[("OTEL_LOGS_EXPORTER", value.as_str())]);
    assert_eq!(claude, vec!["OTEL_LOGS_EXPORTER = …redacted…"]);
}

#[test]
fn codex_otel_preview_stops_at_its_line_and_byte_budget() {
    let many: String = std::iter::once("[otel]\n".to_string())
        .chain((0..100).map(|index| format!("environment = \"e{index}\"\n")))
        .collect();
    let lines = codex_preview(&many);
    assert_eq!(lines.len(), 40);
    assert_eq!(lines.last().map(String::as_str), Some("…truncated…"));

    let long = format!("[otel]\nenvironment = \"{}\"\n", "a".repeat(20_000));
    assert_eq!(codex_preview(&long), vec!["[otel]", "…truncated…"]);
}

#[test]
fn preview_shows_only_supported_values_for_safe_settings() {
    let token = "0123456789abcdef".repeat(2);
    let codex = codex_preview(&format!(
        concat!(
            "[otel]\n",
            "log_user_prompt = \"{token}\"\n",
            "environment = \"{token}\"\n",
            "exporter = \"{token}\"\n",
            "protocol = \"{token}\"\n",
        ),
        token = token,
    ));
    assert_hidden(&codex, &[&token]);
    let claude = claude_preview(&[
        ("CLAUDE_CODE_ENABLE_TELEMETRY", token.as_str()),
        ("CLAUDE_CODE_OTEL_SHUTDOWN_TIMEOUT_MS", token.as_str()),
        ("OTEL_LOGS_EXPORTER", token.as_str()),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", token.as_str()),
    ]);
    assert_hidden(&claude, &[&token]);
    assert!(
        claude.iter().all(|line| line.ends_with("= …redacted…")),
        "{claude:?}"
    );
}

#[test]
fn codex_otel_preview_does_not_echo_malformed_table_headers() {
    let password = short_secret("hdk");
    let lines = codex_preview(&format!(
        "[otel]\n[otel.endpoint=https://alice:{password}@collector]\nenvironment = \"prod\"\n"
    ));
    assert_hidden(&lines, &[&password]);
    assert_eq!(lines, vec!["[otel]", "…redacted…"]);
}

#[test]
fn codex_otel_preview_budget_covers_root_otel_keys() {
    let long_value = format!("otel.environment = \"{}\"\n", "a".repeat(20_000));
    assert_eq!(codex_preview(&long_value), vec!["…truncated…"]);
    let long_key = format!("otel.{}x = 1\n", "a.".repeat(10_000));
    assert_eq!(codex_preview(&long_key), vec!["…truncated…"]);
    // A long root key that only starts with `otel` does not use the budget.
    let unrelated = format!(
        "otel_backup = \"{}\"\n[otel]\nenvironment = \"prod\"\n",
        "a".repeat(20_000)
    );
    assert_eq!(
        codex_preview(&unrelated),
        vec!["[otel]", "environment = …redacted…"]
    );
}

#[test]
fn claude_preview_shows_prometheus_only_for_metrics() {
    let lines = claude_preview(&[
        ("OTEL_METRICS_EXPORTER", "prometheus"),
        ("OTEL_LOGS_EXPORTER", "prometheus"),
        ("OTEL_TRACES_EXPORTER", "prometheus"),
    ]);
    assert_eq!(
        lines,
        vec![
            "OTEL_METRICS_EXPORTER = \"prometheus\"",
            "OTEL_LOGS_EXPORTER = …redacted…",
            "OTEL_TRACES_EXPORTER = …redacted…",
        ]
    );
}

#[test]
fn claude_preview_redacts_user_values_outside_the_allowlist() {
    let password = short_secret("cpw");
    let endpoint = format!("https://alice:{password}@c.example:4318/v1/logs?sig={password}");
    let attributes = format!("team={password}");
    let protocol = format!("grpc {password}");
    let lines = claude_preview(&[
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "1"),
        ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", endpoint.as_str()),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", protocol.as_str()),
        ("OTEL_EXPORTER_OTLP_HEADERS", "x-tenant=abc"),
        ("OTEL_RESOURCE_ATTRIBUTES", attributes.as_str()),
    ]);
    assert_hidden(&lines, &[&password]);
    assert_eq!(
        lines,
        vec![
            "CLAUDE_CODE_ENABLE_TELEMETRY = \"1\"",
            "OTEL_EXPORTER_OTLP_PROTOCOL = …redacted…",
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT = …redacted…",
            "OTEL_EXPORTER_OTLP_HEADERS = …redacted…",
            "OTEL_RESOURCE_ATTRIBUTES = …redacted…",
        ]
    );
}

#[test]
fn codex_fence_shows_only_ottto_lines_in_full() {
    let secret = short_secret("fnc");
    let password = short_secret("fpw");
    let signature = short_secret("fsg");
    let lines = codex_preview(&format!(
        concat!(
            "# ottto:start\n",
            "otel.environment = \"prod\"\n",
            "otel.exporter.\"otlp-http\" = {{ endpoint = \"https://api.vendor.example/v1/logs\", headers = {{ \"x-vendor-team\" = \"{secret}\" }} }}\n",
            "otel.metrics_exporter.\"otlp-http\" = {{ endpoint = \"http://127.0.0.1:4319/v1/metrics\", protocol = \"binary\", headers = {{ \"X-Ottto-Local-Relay\" = \"{secret}\" }} }}\n",
            "[otel.exporter.\"otlp-grpc\".headers]\n",
            "\"x-team\" = \"{secret}\"\n",
            "# old key {secret}\n",
            "[otel.trace_exporter.\"otlp-http\"]\n",
            "endpoint = \"https://bob:{password}@c.example/v1/traces?sig={signature}\"\n",
            "# ottto:end\n",
            "after = \"{secret}\"\n",
        ),
        secret = secret,
        password = password,
        signature = signature,
    ));
    assert_hidden(&lines, &[&secret, &password, &signature]);
    assert_eq!(
        lines,
        vec![
            "# ottto:start",
            "otel.environment = \"prod\"",
            "otel.exporter.\"otlp-http\" = …redacted…",
            "otel.metrics_exporter.\"otlp-http\" = …redacted…",
            "[otel.exporter.\"otlp-grpc\".headers]",
            "\"…redacted…\" = …redacted…",
            "[otel.trace_exporter.\"otlp-http\"]",
            "endpoint = …redacted…",
            "# ottto:end",
        ]
    );
}

#[test]
fn codex_otel_preview_masks_unplain_key_and_table_names() {
    let secret = short_secret("nam");
    let long_name = "n".repeat(40);
    let lines = codex_preview(&format!(
        concat!(
            "[otel.exporter.\"team {secret}\"]\n",
            "\"key {secret}\" = 1\n",
            "\"{long_name}\".protocol = \"binary\"\n",
            "[otel.exporter.\"{long_name}\"]\n",
        ),
        secret = secret,
        long_name = long_name,
    ));
    assert_hidden(&lines, &[&secret, &long_name]);
    assert_eq!(
        lines,
        vec![
            "[otel.exporter.\"…redacted…\"]",
            "\"…redacted…\" = …redacted…",
            "\"…redacted…\".protocol = …redacted…",
            "[otel.exporter.\"…redacted…\"]",
        ]
    );
}

#[test]
fn codex_otel_preview_masks_environment_values() {
    let lines = codex_preview(concat!(
        "[otel]\n",
        "environment = \"prod\"\n",
        "[otel.exporter.\"otlp-http\"]\n",
        "environment = \"prod\"\n",
        "[otel.custom]\n",
        "environment = \"prod\"\n",
    ));
    assert_eq!(
        lines,
        vec![
            "[otel]",
            "environment = …redacted…",
            "[otel.exporter.\"otlp-http\"]",
            "environment = …redacted…",
            "[otel.\"…redacted…\"]",
            "environment = …redacted…",
        ]
    );
}

#[test]
fn claude_preview_verifies_ottto_shapes_before_showing_them() {
    let edited = format!(
        "service.name=claude-code,ottto.source=claude_code,ottto.machine_id={}",
        short_secret("mid")
    );
    let extended = format!(
        "service.name=claude-code,ottto.source=claude_code,ottto.machine_id=otm_{},team=x",
        "0123456789abcdef".repeat(2)
    );
    let lines = claude_preview(&[
        (
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
            "http://127.0.0.1:43119/v1/logs",
        ),
        ("OTEL_RESOURCE_ATTRIBUTES", edited.as_str()),
    ]);
    assert_eq!(
        lines,
        vec![
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT = \"http://127.0.0.1:43119/…\"",
            "OTEL_RESOURCE_ATTRIBUTES = …redacted…",
        ]
    );
    assert_eq!(
        claude_preview(&[("OTEL_RESOURCE_ATTRIBUTES", extended.as_str())]),
        vec!["OTEL_RESOURCE_ATTRIBUTES = …redacted…"]
    );
    // A backslash in the decoded JSON value hides the whole endpoint.
    let password = short_secret("cbs");
    let backslash = format!("https://c.example\\{password}@d.example/v1/logs");
    let lines = claude_preview(&[("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", backslash.as_str())]);
    assert_eq!(lines, vec!["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT = …redacted…"]);
}

#[test]
fn codex_fence_markers_inside_a_multiline_string_are_not_a_fence() {
    let secret = short_secret("mls");
    let lines = codex_preview(&format!(
        concat!(
            "note = \"\"\"\n",
            "# ottto:start\n",
            "\"x-team\" = \"{secret}\"\n",
            "# ottto:end\n",
            "\"\"\"\n",
            "[otel]\n",
            "log_user_prompt = true\n",
        ),
        secret = secret,
    ));
    assert_hidden(&lines, &[&secret]);
    assert_eq!(lines, vec!["[otel]", "log_user_prompt = true"]);
}

#[test]
fn codex_fence_needs_a_real_closing_marker() {
    let body = concat!(
        "# ottto:start\n",
        "note = \"\"\"\n",
        "# ottto:end\n",
        "\"\"\"\n",
        "[otel]\n",
        "log_user_prompt = true\n",
    );
    assert_eq!(
        codex_preview(body),
        vec!["[otel]", "log_user_prompt = true"]
    );
}

#[test]
fn codex_fence_ignores_quoted_markers_when_a_real_pair_exists() {
    let body = concat!(
        "\u{feff}# ottto:start\n",
        "note = '''\n",
        "# ottto:start\n",
        "# ottto:end\n",
        "'''\n",
        "otel.log_user_prompt = false\n",
        "# ottto:end\n",
        "[profile]\n",
        "log_user_prompt = true\n",
    );
    assert_eq!(
        codex_preview(body),
        vec![
            "# ottto:start",
            "\"…redacted…\" = …redacted…",
            "…redacted…",
            "…redacted…",
            "…redacted…",
            "otel.log_user_prompt = false",
            "# ottto:end",
        ]
    );
}

#[test]
fn preview_generated_endpoint_exemptions_require_canonical_tcp_ports() {
    for port in ["99999", "04319", "0"] {
        let endpoint = format!("http://127.0.0.1:{port}/v1/logs");
        let claude = claude_preview(&[("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", &endpoint)]);
        let expected = if port == "99999" {
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT = …redacted…".to_string()
        } else {
            format!("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT = \"http://127.0.0.1:{port}/…\"")
        };
        assert_eq!(claude, vec![expected], "{port}");
        let codex = codex_preview(&format!(
            "# ottto:start\notel.exporter.\"otlp-http\" = {{ endpoint = \"{endpoint}\", protocol = \"binary\", headers = {{ \"X-Ottto-Local-Relay\" = \"codex\" }} }}\n# ottto:end\n"
        ));
        assert_eq!(
            codex,
            vec![
                "# ottto:start",
                "otel.exporter.\"otlp-http\" = …redacted…",
                "# ottto:end",
            ],
            "{port}"
        );
    }
}

#[test]
fn managed_config_preview_keeps_ottto_lines_unchanged() {
    // A fence as older Ottto versions wrote it, pinned as literal text.
    let fence = [
        "# ottto:start",
        "otel.environment = \"prod\"",
        "otel.log_user_prompt = false",
        "otel.exporter.\"otlp-http\" = { endpoint = \"http://127.0.0.1:4319/v1/logs\", protocol = \"binary\", headers = { \"X-Ottto-Local-Relay\" = \"codex\" } }",
        "otel.trace_exporter.\"otlp-http\" = { endpoint = \"http://127.0.0.1:4319/v1/traces\", protocol = \"binary\", headers = { \"X-Ottto-Local-Relay\" = \"codex\" } }",
        "otel.metrics_exporter.\"otlp-http\" = { endpoint = \"http://127.0.0.1:4319/v1/metrics\", protocol = \"binary\", headers = { \"X-Ottto-Local-Relay\" = \"codex\" } }",
        "# ottto:end",
    ];
    for newline in ["\n", "\r\n"] {
        let body = format!("top = 1{newline}{}{newline}", fence.join(newline));
        assert_eq!(codex_preview(&body), fence, "{newline:?}");
    }

    let machine_id = "otm_0123456789abcdef0123456789abcdef";
    let env = super::claude_code_relay_env_for_machine_id(machine_id, "http://127.0.0.1:43119");
    let pairs: Vec<(&str, &str)> = env
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    assert_eq!(
        claude_preview(&pairs),
        vec![
            "CLAUDE_CODE_ENABLE_TELEMETRY = \"1\"",
            "CLAUDE_CODE_ENHANCED_TELEMETRY_BETA = \"1\"",
            "CLAUDE_CODE_OTEL_SHUTDOWN_TIMEOUT_MS = \"10000\"",
            "OTEL_METRICS_EXPORTER = \"otlp\"",
            "OTEL_LOGS_EXPORTER = \"otlp\"",
            "OTEL_TRACES_EXPORTER = \"otlp\"",
            "OTEL_EXPORTER_OTLP_PROTOCOL = \"http/protobuf\"",
            "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL = \"http/json\"",
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT = \"http://127.0.0.1:43119/v1/metrics\"",
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT = \"http://127.0.0.1:43119/v1/logs\"",
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT = \"http://127.0.0.1:43119/v1/traces\"",
            "OTEL_EXPORTER_OTLP_HEADERS = …redacted…",
            "OTEL_RESOURCE_ATTRIBUTES = \"service.name=claude-code,ottto.source=claude_code,ottto.machine_id=…redacted…\"",
        ]
    );
}
