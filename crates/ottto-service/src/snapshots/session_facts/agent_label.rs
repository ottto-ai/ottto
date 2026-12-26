//! Agent display labels: the sanitizer for provider-supplied labels and its length limit.

/// Hard cap for a subagent display label (workflow `label` or Task
/// `description`). Longer values are truncated, not rejected: the leading
/// characters of a title-shaped value are still a useful title, and the cap is
/// what keeps a pathological description from smuggling prompt content.
pub(in crate::snapshots) const MAX_CLAUDE_AGENT_LABEL_CHARS: usize = 80;

/// Sanitize a provider-supplied subagent display label.
///
/// Unlike `safe_attribution_token` (identifiers only), a label is short human
/// text: whitespace is collapsed, then the value must pass a conservative
/// printable-ASCII allowlist — anything with control characters, non-ASCII, or
/// separator-smuggling backslashes is dropped rather than repaired. Values are
/// truncated to `MAX_CLAUDE_AGENT_LABEL_CHARS`, and anything that still looks
/// like a path escapes the allowlist via the same forbidden fragments the
/// attribution tokens use.
pub(in crate::snapshots) fn safe_claude_agent_display_label(value: String) -> Option<String> {
    let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
    // Asked for the whole label, then cut.
    if normalized.is_empty() || crate::key_shapes::holds_key(&normalized) {
        return None;
    }
    if !normalized.chars().all(|character| {
        character.is_ascii_alphanumeric()
            || matches!(
                character,
                ' ' | '.'
                    | ','
                    | ':'
                    | ';'
                    | '_'
                    | '-'
                    | '+'
                    | '#'
                    | '('
                    | ')'
                    | '\''
                    | '&'
                    | '/'
                    | '?'
                    | '!'
            )
    }) {
        return None;
    }
    let truncated: String = normalized
        .chars()
        .take(MAX_CLAUDE_AGENT_LABEL_CHARS)
        .collect();
    let lowered = truncated.to_ascii_lowercase();
    if crate::session_attribution::ATTRIBUTION_FORBIDDEN_FRAGMENTS
        .iter()
        .any(|fragment| lowered.contains(fragment))
        || ottto_protocol::path_roots::contains_home_root(&lowered)
    {
        return None;
    }
    Some(truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [behaviour] The whole label is checked for the shape of a key before the cut.
    #[test]
    fn a_label_is_checked_whole_before_it_is_cut() {
        let words = "word ".repeat(14);
        let plain = format!("{words}and a tail that runs past the limit");
        let cut = safe_claude_agent_display_label(plain).expect("a plain label");
        assert_eq!(cut.chars().count(), MAX_CLAUDE_AGENT_LABEL_CHARS);
        // Starts before the limit and ends after it.
        let shaped = format!("{words}api_key:{}", "a1b2".repeat(3));
        assert_eq!(safe_claude_agent_display_label(shaped), None);
    }
}
