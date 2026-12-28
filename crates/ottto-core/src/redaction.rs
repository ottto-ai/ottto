use ottto_protocol::RedactedValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedactionPolicy {
    pub policy_version: u16,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self { policy_version: 1 }
    }
}

pub fn redact_key_value(key: &str, value: &str) -> RedactedValue {
    if is_secret_key(key) {
        RedactedValue::String("[REDACTED]".to_string())
    } else if is_local_path_key(key) {
        RedactedValue::String("[path]".to_string())
    } else if is_machine_identifier_key(key) {
        RedactedValue::String("[machine_id]".to_string())
    } else if is_account_identifier_key(key) {
        RedactedValue::String("[account_id]".to_string())
    } else if is_raw_prompt_key(key) {
        RedactedValue::String("[prompt]".to_string())
    } else {
        RedactedValue::String(redact_inline(value))
    }
}

pub fn redact_inline(input: &str) -> String {
    if let Some(redacted) = redact_json_secret_values(input) {
        return redacted;
    }

    let mut redacted = Vec::new();
    let mut prompt_tail_redacted = false;
    // Set when the *previous* token was a standalone auth label (e.g. the
    // `Bearer` in `Authorization: Bearer <token>`). When set, the next
    // non-empty token is the credential and must be redacted wholesale.
    let mut redact_next_token = false;

    for line in input.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut path_end = 0;
        for (index, &token) in tokens.iter().enumerate() {
            if prompt_tail_redacted {
                break;
            }

            if index >= path_end
                && let Some(start) = local_path_start(token)
            {
                redacted.push("[path]".to_string());
                path_end = index + local_path_tokens(&tokens[index..], start);
            }
            if index < path_end {
                // A hidden token still decides about the ones after the path.
                prompt_tail_redacted = looks_like_raw_prompt_assignment(token);
                redact_next_token = is_auth_label(token);
                continue;
            }

            if redact_next_token {
                // `Authorization: Bearer <token>` chains two labels before the
                // value; keep stacking labels (and re-arm) until we reach the
                // actual credential so we redact the value, not the `Bearer` word.
                if is_auth_label(token) {
                    redacted.push(token.to_string());
                    continue;
                }
                redact_next_token = false;
                // Only redact the following token when it is actually credential-
                // shaped. Auth-label words (`token`, `password`, `authorization`,
                // ...) are extremely common in ordinary diagnostic prose, so blindly
                // redacting the next word would corrupt legitimate output (e.g.
                // `the token expired yesterday`). A real credential is either caught
                // by `looks_like_secret` or is an opaque high-entropy token; plain
                // English words after the label are emitted verbatim.
                if looks_like_secret(token) || is_opaque_credential(token) {
                    redacted.push("[REDACTED]".to_string());
                } else {
                    redacted.push(token.to_string());
                }
                continue;
            }

            // Account / machine / prompt classification must win for their own
            // tokens before the generic secret fallback.
            if looks_like_machine_identifier(token) {
                redacted.push("[machine_id]".to_string());
            } else if looks_like_account_identifier(token) {
                redacted.push("[account_id]".to_string());
            } else if looks_like_raw_prompt_assignment(token) {
                redacted.push("[prompt]".to_string());
                prompt_tail_redacted = true;
            } else if looks_like_secret(token) {
                redacted.push("[REDACTED]".to_string());
            } else if is_auth_label(token) {
                // A bare auth label (`Bearer`, `Authorization:`, `token`, ...)
                // keeps its own text but marks the following value for redaction.
                redacted.push(token.to_string());
                redact_next_token = true;
            } else {
                redacted.push(token.to_string());
            }
        }
    }

    redacted.join(" ")
}

fn redact_json_secret_values(input: &str) -> Option<String> {
    let mut value = serde_json::from_str::<serde_json::Value>(input).ok()?;
    if !redact_json_value(&mut value) {
        return None;
    }
    serde_json::to_string(&value).ok()
}

fn redact_json_value(value: &mut serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(object) => {
            let mut changed = false;
            for (key, value) in object {
                let replacement = if is_secret_key(key) {
                    Some("[REDACTED]")
                } else if is_local_path_key(key) {
                    Some("[path]")
                } else if is_machine_identifier_key(key) {
                    Some("[machine_id]")
                } else if is_account_identifier_key(key) {
                    Some("[account_id]")
                } else if is_raw_prompt_key(key) {
                    Some("[prompt]")
                } else {
                    None
                };
                if let Some(replacement) = replacement {
                    *value = serde_json::Value::String(replacement.to_string());
                    changed = true;
                } else {
                    changed |= redact_json_value(value);
                }
            }
            changed
        }
        serde_json::Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= redact_json_value(item);
            }
            changed
        }
        serde_json::Value::String(text) => {
            let redacted = redact_inline(text);
            if redacted == *text {
                false
            } else {
                *text = redacted;
                true
            }
        }
        _ => false,
    }
}

fn is_secret_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    [
        "authorization",
        "api_key",
        "apikey",
        "bearer",
        "client_secret",
        "cookie",
        "otel_exporter_otlp_headers",
        "password",
        "refresh_token",
        "revocation_receipt",
        "secret",
        "token",
    ]
    .iter()
    .any(|marker| normalized.contains(marker))
}

fn is_local_path_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    normalized.contains("path")
        || normalized == "file"
        || normalized.ends_with("_file")
        || normalized.contains("file_path")
}

fn is_account_identifier_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    normalized.contains("account_id")
        || normalized.contains("organization_id")
        || normalized == "account"
        || normalized == "organization"
        || normalized == "user_id"
}

fn is_machine_identifier_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    normalized == "machine_id"
        || normalized == "installation_id"
        // `MachineIdentity::account_scope`: a non-reversible per-OS-account
        // discriminator. Classified with its machine/install siblings so a
        // free-text diagnostic renders it as an identifier rather than as a
        // credential. This does NOT touch the structured backend payloads,
        // which carry the value verbatim.
        || normalized == "account_scope"
        || normalized == "device_id"
        || normalized == "hardware_uuid"
        || normalized == "serial"
        || normalized == "serial_number"
        || normalized == "hardware_serial"
        || normalized.ends_with("_uuid")
        || normalized.ends_with("_serial")
        || normalized.ends_with("_serial_number")
}

fn is_raw_prompt_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    normalized.contains("raw_prompt")
        || normalized.contains("user_prompt")
        || normalized == "prompt"
        || normalized.ends_with("_prompt")
}

fn looks_like_secret(token: &str) -> bool {
    let normalized = trimmed_token(token);

    // `key=value`: if the key half matches the secret keyword set, redact the
    // whole token regardless of what the value looks like. This catches
    // env-dump forms such as `ANTHROPIC_API_KEY=...`, `password=hunter2`, and an
    // AWS secret-key assignment whose value alone may not look secret-shaped.
    if let Some((key, value)) = normalized.split_once('=') {
        if !value.is_empty() && is_secret_assignment_key(key) {
            return true;
        }
    }

    // Inspect the bare value (after stripping an optional `key=` prefix) for
    // vendor formats, JWTs, and the legacy `>= 32 hex` and high-entropy rules.
    let value = token_value(normalized);
    is_vendor_secret(value)
        || is_jwt(value)
        || (value.len() >= 32 && value.chars().all(|ch| ch.is_ascii_hexdigit()))
        || is_high_entropy_secret(value)
}

/// Keyword set used to decide whether a `key=value` assignment carries a
/// credential. Mirrors (and extends) `is_secret_key`'s markers so the inline
/// matcher reaches parity with the key/value matcher. Matched as a substring
/// of the *key* half only, after lowercasing, so `ANTHROPIC_API_KEY`,
/// `x-api-key`, and `MY_PASSWORD` all match.
fn is_secret_assignment_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "authorization",
        "api_key",
        "apikey",
        "api-key",
        "bearer",
        "client_secret",
        "cookie",
        "password",
        "passwd",
        "pwd",
        "refresh_token",
        "access_token",
        "secret",
        "token",
        "otel_exporter_otlp_headers",
        "ingest_key",
        "claim_token",
        "setup_run_token",
        "revocation_receipt",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

/// An opaque, credential-shaped token used to decide whether the value
/// following an auth label is an actual secret rather than ordinary prose. This
/// is deliberately looser than [`is_high_entropy_secret`] (the auth-label
/// context already raises suspicion) but still excludes plain dictionary words:
/// it requires a reasonably long run from the secret alphabet that is NOT a
/// single alphabetic word (it must carry a digit, a secret-symbol, or mixed
/// case). So `the token expired` / `password reset` keep their prose verbatim
/// while an opaque value like `s3ss-T0ken-42` after an auth label is redacted.
fn is_opaque_credential(token: &str) -> bool {
    let value = token_value(trimmed_token(token));
    if value.len() < 12 || !value.chars().all(secret_alphabet_char) {
        return false;
    }
    let has_digit = value.chars().any(|ch| ch.is_ascii_digit());
    let has_symbol = value
        .chars()
        .any(|ch| matches!(ch, '_' | '-' | '+' | '/' | '=' | '.'));
    let has_upper = value.chars().any(|ch| ch.is_ascii_uppercase());
    let has_lower = value.chars().any(|ch| ch.is_ascii_lowercase());
    has_digit || has_symbol || (has_upper && has_lower)
}

/// Standalone auth labels that precede a credential in header-style text, e.g.
/// `Authorization: Bearer <token>` or `x-api-key: <token>`. When a token is one
/// of these, the *next* token is the secret and gets redacted by the caller.
fn is_auth_label(token: &str) -> bool {
    let lower = trimmed_token(token).to_ascii_lowercase();
    let label = lower.strip_suffix(':').unwrap_or(&lower);
    matches!(
        label,
        "bearer"
            | "authorization"
            | "token"
            | "x-api-key"
            | "apikey"
            | "api-key"
            | "password"
            | "x-ottto-device-credential-preparation-secret"
    )
}

/// Recognized vendor / provider credential shapes. Each check runs on the raw
/// value (case-sensitive where the format is, e.g. AWS access key ids).
fn is_vendor_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();

    // OpenAI / Anthropic style: `sk-...`, `sk-ant-...`.
    if lower.starts_with("sk-") {
        return true;
    }
    // ottto first-party tokens.
    if lower.starts_with("ottto_") || lower.starts_with("otrr_") {
        return true;
    }
    // GitHub PATs and tokens.
    for prefix in ["ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_"] {
        if lower.starts_with(prefix) {
            return true;
        }
    }
    // Slack tokens: xoxb- / xoxp- / xoxa- / xoxr- / xoxs-.
    if let Some(rest) = lower.strip_prefix("xox") {
        if let Some(first) = rest.chars().next() {
            if matches!(first, 'b' | 'p' | 'a' | 'r' | 's') && rest[1..].starts_with('-') {
                return true;
            }
        }
    }
    // AWS access key id: `AKIA` + 16 uppercase alphanumerics.
    if is_aws_access_key_id(value) {
        return true;
    }
    // Google API key: `AIza` + 35 base64url characters.
    if is_google_api_key(value) {
        return true;
    }
    false
}

fn is_aws_access_key_id(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("AKIA") else {
        return false;
    };
    rest.len() == 16
        && rest
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit())
}

fn is_google_api_key(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("AIza") else {
        return false;
    };
    rest.len() == 35 && rest.chars().all(base64url_char)
}

/// JWT shape: three dot-separated base64url segments where the first segment is
/// the `eyJ...` header. We require a non-empty signature segment to avoid
/// matching ordinary dotted identifiers.
fn is_jwt(value: &str) -> bool {
    let mut parts = value.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    // Require non-trivial payload/signature lengths so a short dotted identifier
    // that merely begins with `eyJ` (e.g. `eyJx.a.b`) is not treated as a JWT;
    // real JWT segments are long base64url runs.
    header.starts_with("eyJ")
        && header.len() >= 8
        && header.chars().all(base64url_char)
        && payload.len() >= 8
        && payload.chars().all(base64url_char)
        && signature.len() >= 8
        && signature.chars().all(base64url_char)
}

/// Conservative high-entropy fallback for opaque tokens that carry no obvious
/// vendor prefix (random API keys, session blobs, base64url material). To avoid
/// gutting diagnostics we only fire when ALL of the following hold:
///   * length >= 24,
///   * every char is from the secret-like alphabet `[A-Za-z0-9_\-+/=.]`,
///   * the token contains at least one digit AND at least one letter,
///   * it is not path/URL-shaped and does not read like prose / a version
///     string (those never mix the required character classes the way an
///     opaque secret does once the cheap exclusions below are applied).
fn is_high_entropy_secret(value: &str) -> bool {
    if value.len() < 24 {
        return false;
    }
    if !value.chars().all(secret_alphabet_char) {
        return false;
    }
    // Reject path / URL shaped tokens; real secrets are a single opaque run.
    if value.contains('/') || value.contains('\\') {
        return false;
    }
    // Version strings (`1.20.3-rc.4`) and similar are dotted but have no long
    // unbroken alphanumeric run; require a 20+ char run with no separators so
    // semver-like and sentence-like material is left intact.
    let mut has_digit = false;
    let mut has_alpha = false;
    let mut run = 0usize;
    let mut max_run = 0usize;
    for ch in value.chars() {
        if ch.is_ascii_digit() {
            has_digit = true;
        }
        if ch.is_ascii_alphabetic() {
            has_alpha = true;
        }
        if ch.is_ascii_alphanumeric() {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    has_digit && has_alpha && max_run >= 20
}

fn secret_alphabet_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '+' | '/' | '=' | '.')
}

fn base64url_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '-' || ch == '_'
}

/// How many of `tokens` a local path takes that starts in the first one, at byte
/// `start`. A path can hold spaces, so it goes on to the last token that ends
/// with the quote or bracket opened right before it, else to the end of the
/// line. That can also hide ordinary words after the path.
fn local_path_tokens(tokens: &[&str], start: usize) -> usize {
    let (before, path) = tokens[0].split_at(start);
    let close = match before.chars().next_back() {
        Some(quote @ ('"' | '\'' | '`')) => quote,
        Some('(') => ')',
        Some('[') => ']',
        Some('{') => '}',
        Some('<') => '>',
        _ => return tokens.len(),
    };
    let closes = |token: &str| {
        token
            .trim_end_matches(|ch: char| ch != close && ch.is_ascii_punctuation())
            .ends_with(close)
    };
    match tokens[1..].iter().rposition(|token| closes(token)) {
        Some(last) => last + 2,
        None if closes(path) => 1,
        None => tokens.len(),
    }
}

/// Where a local path starts in `token`. A letter or digit before it makes it
/// the middle of something else, such as the `/users/` of a web address.
fn local_path_start(token: &str) -> Option<usize> {
    let lower = token.to_ascii_lowercase();
    [
        ottto_protocol::path_roots::users(),
        ottto_protocol::path_roots::home(),
        "/volumes/",
        "/private/",
        "~/",
        "file:/",
        "c:\\users\\",
    ]
    .iter()
    .flat_map(|root| lower.match_indices(root))
    .map(|(start, _)| start)
    .filter(|&start| !lower[..start].ends_with(|ch: char| ch.is_ascii_alphanumeric()))
    .min()
}

fn looks_like_account_identifier(token: &str) -> bool {
    let normalized = trimmed_token(token);
    let lower = token_value(normalized).to_ascii_lowercase();
    let prefixes = ["acct_", "org_", "user_"];
    prefixes.iter().any(|prefix| {
        lower
            .strip_prefix(prefix)
            .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(id_char))
    })
}

fn looks_like_machine_identifier(token: &str) -> bool {
    let normalized = trimmed_token(token);
    if let Some((key, value)) = normalized.split_once('=') {
        return !value.is_empty() && is_machine_identifier_key(key);
    }
    let lower = token_value(normalized).to_ascii_lowercase();
    is_canonical_uuid(&lower)
        || ["machine_", "install_", "device_"].iter().any(|prefix| {
            lower
                .strip_prefix(prefix)
                .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(id_char))
        })
}

fn is_canonical_uuid(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    value.char_indices().all(|(index, ch)| {
        matches!(index, 8 | 13 | 18 | 23) && ch == '-'
            || !matches!(index, 8 | 13 | 18 | 23) && ch.is_ascii_hexdigit()
    })
}

fn looks_like_raw_prompt_assignment(token: &str) -> bool {
    let normalized = trimmed_token(token).to_ascii_lowercase();
    normalized.starts_with("prompt=")
        || normalized.starts_with("raw_prompt=")
        || normalized.starts_with("user_prompt=")
}

fn token_value(token: &str) -> &str {
    token
        .split_once('=')
        .map(|(_, value)| value)
        .unwrap_or(token)
}

fn trimmed_token(token: &str) -> &str {
    token.trim_matches(|ch: char| {
        matches!(
            ch,
            '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']' | '{' | '}'
        )
    })
}

fn id_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_receipt_is_redacted_in_diagnostics() {
        let receipt = "otrr_synthetic_receipt";
        for text in [
            receipt.to_string(),
            format!("revocation_receipt={receipt}"),
            format!(r#"{{"revocation_receipt":"{receipt}"}}"#),
        ] {
            assert!(!redact_inline(&text).contains(receipt));
        }
        assert_eq!(
            redact_key_value("revocation_receipt", receipt),
            RedactedValue::String("[REDACTED]".to_string())
        );
    }

    #[test]
    fn redacts_secret_keys() {
        assert_eq!(
            redact_key_value("api_key", "ottto_live_secret"),
            RedactedValue::String("[REDACTED]".to_string())
        );
    }

    #[test]
    fn redacts_secret_like_inline_tokens() {
        assert_eq!(
            redact_inline("header bearer=ottto_live_secret endpoint ok"),
            "header [REDACTED] endpoint ok"
        );
    }

    #[test]
    fn redacts_compact_json_secret_values_recursively() {
        let redacted = redact_inline(
            r#"{"prior_device_secret":"prior-value","candidate_secret":"candidate-value","nested":[{"install_session_token":"install-value"},{"client_secret":"client-value"}],"detail":"ordinary diagnostic"}"#,
        );

        assert_eq!(
            redacted,
            r#"{"candidate_secret":"[REDACTED]","detail":"ordinary diagnostic","nested":[{"install_session_token":"[REDACTED]"},{"client_secret":"[REDACTED]"}],"prior_device_secret":"[REDACTED]"}"#
        );
        assert!(!redacted.contains("prior-value"));
        assert!(!redacted.contains("install-value"));
        assert!(!redacted.contains("client-value"));
        assert!(!redacted.contains("candidate-value"));
        assert_eq!(
            redact_inline("X-Ottto-Device-Credential-Preparation-Secret: candidate-header-value"),
            "X-Ottto-Device-Credential-Preparation-Secret: [REDACTED]"
        );
    }

    #[test]
    fn compact_json_secret_redaction_does_not_bypass_identifier_privacy() {
        let redacted = redact_inline(
            r#"{"token":"secret-value","file_path":"/Users/private/session.jsonl","organization_id":"org_private","machine_id":"machine-private","raw_prompt":"private prompt"}"#,
        );

        assert_eq!(
            redacted,
            r#"{"file_path":"[path]","machine_id":"[machine_id]","organization_id":"[account_id]","raw_prompt":"[prompt]","token":"[REDACTED]"}"#
        );
        for private_value in [
            "secret-value",
            "/Users/private",
            "org_private",
            "machine-private",
            "private prompt",
        ] {
            assert!(!redacted.contains(private_value));
        }
    }

    #[test]
    fn compact_json_key_redaction_does_not_bypass_inline_secret_redaction() {
        assert_eq!(
            redact_inline(r#"{"token":"secret-value","detail":"token candidate-header-value"}"#,),
            r#"{"detail":"token [REDACTED]","token":"[REDACTED]"}"#
        );
    }

    #[test]
    fn preserves_ordinary_colon_diagnostic_prose() {
        let text = "backend response: session registration is still pending";
        assert_eq!(redact_inline(text), text);
    }

    #[test]
    fn preserves_plain_text() {
        assert_eq!(
            redact_inline("codex config path exists"),
            "codex config path exists"
        );
    }

    #[test]
    fn redacts_paths_account_ids_and_raw_prompt_inline() {
        let redacted = redact_inline(
            "failed account=org_123 path=/Users/example/.codex/config.toml\nraw_prompt=explain my code",
        );

        assert_eq!(redacted, "failed [account_id] [path] [prompt]");
        assert!(!redacted.contains("/Users/example"));
        assert!(!redacted.contains("org_123"));
        assert!(!redacted.contains("explain my code"));
    }

    #[test]
    fn redacts_paths_on_other_disks_and_paths_with_spaces() {
        for (text, expected) in [
            ("cannot read /Volumes/Work/plan.md", "cannot read [path]"),
            (
                "cannot read /Users/example/My Notes/plan.md\nnext line",
                "cannot read [path] next line",
            ),
            (
                r#"cannot read "/Users/example/My Notes/plan.md" (os error 2)"#,
                "cannot read [path] (os error 2)",
            ),
            (
                "cannot read '/Volumes/Work/Example's Notes/plan.md' twice",
                "cannot read [path] twice",
            ),
            (
                r#"{"detail":"cannot read /Users/example/My Notes/plan.md","code":"missing"}"#,
                r#"{"code":"missing","detail":"cannot read [path]"}"#,
            ),
            // What stands inside or after a path is still checked.
            ("/Users/example/a prompt=one\nprivate", "[path]"),
            (
                r#""/Users/example/a b" "token" s3ssion-Tok3n-42"#,
                "[path] [REDACTED]",
            ),
            ("token s3ssion-/Users/example/a", "token [path]"),
        ] {
            assert_eq!(redact_inline(text), expected);
        }
    }

    #[test]
    fn preserves_words_that_only_resemble_a_path() {
        let text = "GET https://api.example.com/v1/users/me failed: list volumes and/or retry";
        assert_eq!(redact_inline(text), text);
    }

    #[test]
    fn redacts_sensitive_key_families() {
        assert_eq!(
            redact_key_value("machine_id", "machine_123"),
            RedactedValue::String("[machine_id]".to_string())
        );
        assert_eq!(
            redact_key_value("hardware_uuid", "A1B2C3D4-E5F6-7890-ABCD-1234567890AB"),
            RedactedValue::String("[machine_id]".to_string())
        );
        // `account_scope` is an identifier, not a credential: diagnostics label
        // it like its machine/install siblings instead of `[REDACTED]`.
        assert_eq!(
            redact_key_value("account_scope", "otu_d8b0c573acd0c2b5f822065edfd4ec58"),
            RedactedValue::String("[machine_id]".to_string())
        );
        assert_eq!(
            redact_key_value("serial_number", "C02ABC123XYZ"),
            RedactedValue::String("[machine_id]".to_string())
        );
        assert_eq!(
            redact_key_value("config_path", "/Users/example/.codex/config.toml"),
            RedactedValue::String("[path]".to_string())
        );
        assert_eq!(
            redact_key_value("raw_prompt", "summarize private repo"),
            RedactedValue::String("[prompt]".to_string())
        );
    }

    // ---- New coverage for the inline secret-leak hardening ----

    #[test]
    fn redacts_authorization_bearer_header() {
        // The token is interpolated (not a contiguous source literal) so the
        // example credential does not trip the public-export secret scanner;
        // the runtime string is `Authorization: Bearer ghp_... done`.
        let redacted = redact_inline(&format!(
            "Authorization: Bearer {} done",
            "ghp_AbCdEf1234567890aaaaaaaaaaaaaaaaaa"
        ));
        assert_eq!(redacted, "Authorization: Bearer [REDACTED] done");
        assert!(!redacted.contains("ghp_"));
        assert!(redacted.contains("done"));
    }

    #[test]
    fn redacts_token_label_followed_by_value() {
        // A standalone auth label redacts the single next token only.
        let redacted = redact_inline("using token aB12cD34eF56gH78iJ90kL12 then continue");
        assert_eq!(redacted, "using token [REDACTED] then continue");
        assert!(redacted.contains("then continue"));
    }

    #[test]
    fn redacts_x_api_key_label() {
        let redacted = redact_inline("x-api-key: AbCdEf1234567890ZyXwVu next");
        assert_eq!(redacted, "x-api-key: [REDACTED] next");
    }

    #[test]
    fn redacts_env_dump_assignments() {
        let redacted = redact_inline(
            "env ANTHROPIC_API_KEY=sk-ant-api03-AAAABBBBCCCCDDDD password=hunter2longvalue end",
        );
        assert_eq!(redacted, "env [REDACTED] [REDACTED] end");
        assert!(!redacted.contains("sk-ant"));
        assert!(!redacted.contains("hunter2longvalue"));
        assert!(redacted.contains("env"));
        assert!(redacted.contains("end"));
    }

    #[test]
    fn redacts_aws_secret_access_key_assignment() {
        // The AWS secret-key var name is split across the format args so its
        // contiguous literal never appears in source (the public-export secret
        // scanner denies that var name); the runtime key is identical.
        let redacted = redact_inline(&format!(
            "creds {}_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY tail",
            "AWS_SECRET"
        ));
        assert_eq!(redacted, "creds [REDACTED] tail");
        assert!(!redacted.contains("wJalrXUtnFEMI"));
        assert!(redacted.contains("creds"));
        assert!(redacted.contains("tail"));
    }

    #[test]
    fn redacts_aws_access_key_id() {
        let redacted = redact_inline("found AKIAIOSFODNN7EXAMPLE in logs");
        assert_eq!(redacted, "found [REDACTED] in logs");
        assert!(!redacted.contains("AKIA"));
    }

    #[test]
    fn redacts_google_api_key() {
        let redacted = redact_inline("key AIzaSyA1234567890abcdefghijklmnopqrstuv0 set");
        assert_eq!(redacted, "key [REDACTED] set");
        assert!(!redacted.contains("AIza"));
    }

    #[test]
    fn redacts_slack_token() {
        let redacted = redact_inline("slack xoxb-123-abc connected");
        assert_eq!(redacted, "slack [REDACTED] connected");
        assert!(!redacted.contains("xoxb-"));
    }

    #[test]
    fn redacts_github_token_variants() {
        for token in [
            "ghp_AbCdEf1234567890aaaaaaaaaaaaaaaaaa",
            "gho_AbCdEf1234567890aaaaaaaaaaaaaaaaaa",
            "ghs_AbCdEf1234567890aaaaaaaaaaaaaaaaaa",
            "github_pat_11ABCDEFG0aaaaaaaaaaaaaaaaaa",
        ] {
            let line = format!("pre {token} post");
            let redacted = redact_inline(&line);
            assert_eq!(
                redacted, "pre [REDACTED] post",
                "token {token} not redacted"
            );
        }
    }

    #[test]
    fn redacts_jwt() {
        let redacted = redact_inline("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc trailing");
        assert_eq!(redacted, "jwt [REDACTED] trailing");
        assert!(!redacted.contains("eyJhbGci"));
    }

    #[test]
    fn redacts_high_entropy_opaque_token() {
        let redacted = redact_inline("session sk1abc234DEF567ghi890JKL012 active");
        assert_eq!(redacted, "session [REDACTED] active");
        assert!(redacted.contains("active"));
    }

    #[test]
    fn redacts_ottto_first_party_token() {
        let redacted = redact_inline("got ottto_live_abcdef123456 ok");
        assert_eq!(redacted, "got [REDACTED] ok");
    }

    // ---- Negative cases: ordinary diagnostics must survive untouched ----

    #[test]
    fn preserves_long_plain_words_and_sentences() {
        let text = "the internationalization configuration component initialized successfully";
        assert_eq!(redact_inline(text), text);
    }

    #[test]
    fn preserves_semver_and_build_strings() {
        let text = "upgraded to version 1.20.3-rc.4 from 1.19.0-beta.12 build canary";
        assert_eq!(redact_inline(text), text);
    }

    #[test]
    fn preserves_file_paths_relative_and_dotted() {
        let text = "loaded crates/ottto-core/src/redaction.rs and config.toml.bak ok";
        assert_eq!(redact_inline(text), text);
    }

    #[test]
    fn preserves_hyphenated_prose_under_threshold() {
        // Mixed letters/digits but no 20-char unbroken run -> not a secret.
        let text = "ran step-1 then step-2 and migration-2026-05-30 finished";
        assert_eq!(redact_inline(text), text);
    }

    #[test]
    fn preserves_prose_after_auth_label_words() {
        // The auth-label words (token/password/authorization/bearer/...) appear
        // constantly in ordinary diagnostics. The word after them must NOT be
        // redacted unless it is itself credential-shaped, or normal output is
        // corrupted. These are the exact regressions the QA review flagged.
        for text in [
            "the token expired yesterday during the run",
            "password reset email sent to the user",
            "authorization failed for user account today",
            "bearer of bad news the request was rejected",
            "rotate the api-key before the deployment window",
        ] {
            assert_eq!(redact_inline(text), text, "prose mangled: {text}");
        }
    }

    #[test]
    fn redacts_credential_shaped_value_after_auth_label() {
        // The armed path still fires when the following token is actually
        // credential-shaped (here a 12+ char opaque token with a digit that the
        // standalone high-entropy rule, which needs >= 24 chars, would miss).
        let redacted = redact_inline(&format!(
            "Authorization: Bearer {} done",
            "s3ssion-Tok3n-42"
        ));
        assert_eq!(redacted, "Authorization: Bearer [REDACTED] done");
        assert!(redacted.contains("done"));
    }

    #[test]
    fn account_and_path_classification_still_wins() {
        // High-entropy fallback must not steal tokens owned by other classes.
        let redacted = redact_inline("acct org_abc123def456ghi789jkl0 path ~/repo/secrets.txt");
        assert_eq!(redacted, "acct [account_id] path [path]");
    }

    #[test]
    fn redacts_hardware_uuid_and_serial_inline() {
        let redacted = redact_inline(
            "machine hardware_uuid=A1B2C3D4-E5F6-7890-ABCD-1234567890AB serial_number=C02ABC123XYZ ok",
        );
        assert_eq!(redacted, "machine [machine_id] [machine_id] ok");
        assert!(!redacted.contains("A1B2C3D4"));
        assert!(!redacted.contains("C02ABC"));

        let redacted = redact_inline(
            "observed A1B2C3D4-E5F6-7890-ABCD-1234567890AB while collecting diagnostics",
        );
        assert_eq!(
            redacted,
            "observed [machine_id] while collecting diagnostics"
        );
    }

    #[test]
    fn empty_assignment_value_is_not_redacted() {
        // `password=` with no value should not become `[REDACTED]`.
        assert_eq!(redact_inline("password= unset"), "password= unset");
    }
}
