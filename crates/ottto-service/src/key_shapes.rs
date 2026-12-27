//! Whether a text holds the shape of a key.
//!
//! A kind is known by its start and a shortest length, so a key cut short
//! still counts. The cases in `fixtures/key_shapes_v1.json` are shared with the
//! receiver byte for byte.

use regex::Regex;
use std::sync::LazyLock;

/// Before a key: the start of the text, anything but an ASCII letter or digit,
/// or an encoded sign such as `%20`.
const FREE: &str = r"(?:^|[^A-Za-z0-9]|%[0-9A-Fa-f]{2})";
/// The names of a `name=value` pair, in ASCII letters of either case.
const NAMES: &str = "(?i-u:access[_-]?token|api[_-]?key|auth[_-]?token|client[_-]?secret\
    |id[_-]?token|passw(?:or)?d|refresh[_-]?token|secret[_-]?(?:access[_-]?)?key|private[_-]?key)";
/// White space as the receiver's rule reads it.
const SPACE: &str = r"[\s\x1c-\x1f]";
const QUOTE: &str = r#"(?:\\?["'])"#;

/// At least `least` signs of `[class]` with one of `[needed]` anywhere in the
/// run; `plain` is `class` without `needed`. Spelled out by where the first
/// needed sign stands, because the pattern language has no look-ahead.
fn run_with(class: &str, plain: &str, needed: &str, least: usize) -> String {
    let mut ways: Vec<String> = (0..least)
        .map(|at| format!("[{plain}]{{{at}}}[{needed}][{class}]{{{}}}", least - 1 - at))
        .collect();
    ways.push(format!("[{plain}]{{{least},}}[{needed}]"));
    format!("(?:{})", ways.join("|"))
}

static KEY: LazyLock<Regex> = LazyLock::new(|| {
    // An ordinary name can start like these, so the run needs a digit or a capital.
    let wordy = run_with("A-Za-z0-9_.-", "a-z_.-", "0-9A-Z", 16);
    // The value of a name: only with a digit, since "password: validation" is a sentence.
    let value = run_with(r#"^\s\x1c-\x1f"'\\"#, r#"^\s\x1c-\x1f"'\\0-9"#, "0-9", 6);
    let flag_value = format!(
        r#"(?:[0-9][^\s\x1c-\x1f"'\\]{{5}}|[^\s\x1c-\x1f"'\\0-9-]{})"#,
        run_with(r#"^\s\x1c-\x1f"'\\"#, r#"^\s\x1c-\x1f"'\\0-9"#, "0-9", 5)
    );
    Regex::new(&format!(
        "{FREE}(?:otel_[0-9a-fA-F]{{16}}\
         |(?:otdev|otsi|otsr|otrelay|otsc|otsct|otrr)_[A-Za-z0-9_-]{{16}}\
         |oc[cs]_[A-Za-z0-9]{{16}}\
         |(?:AKIA|ASIA)[0-9A-Z]{{16}}(?:$|[^A-Za-z0-9])\
         |(?:eyJ|AIza)[A-Za-z0-9_-]{{16}}\
         |(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{{16}}\
         |xox[abeoprs]-[A-Za-z0-9-]{{10}}\
         |(?:sk-|[sr]k_(?:live|test)_|glpat-|npm_|hf_|ya29\\.){wordy}\
         |(?i-u:bearer){SPACE}+[A-Za-z0-9._~+/=-]{{20}}\
         |{NAMES}{QUOTE}?{SPACE}*[=:]{SPACE}*(?:{QUOTE}{SPACE}*)?{value})\
         |--{NAMES}(?:=|{SPACE}+){QUOTE}?{flag_value}\
         |-----BEGIN"
    ))
    .expect("constant pattern")
});

#[cfg(test)]
thread_local! {
    static OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `build` with the rule off, for a test that compares both.
#[cfg(test)]
pub(crate) fn without_the_rule<T>(build: impl FnOnce() -> T) -> T {
    struct Back(bool);
    impl Drop for Back {
        fn drop(&mut self) {
            OFF.set(self.0);
        }
    }
    let _back = Back(OFF.replace(true));
    build()
}

/// Whether `text` holds the shape of a key anywhere in it.
pub(crate) fn holds_key(text: &str) -> bool {
    #[cfg(test)]
    if OFF.get() {
        return false;
    }
    KEY.is_match(text)
}

/// Whether a lower-case text holds what can be the start of an ingest key.
/// That key goes on in hex, so a name such as `otel_exporter` holds none: at
/// most 7 hex signs, then a letter from g to z. Never do this for the other
/// Ottto keys: they are not hex, so any letter can be theirs.
pub(crate) fn holds_ingest_key_start(lowered: &str) -> bool {
    lowered.match_indices("otel_").any(|(at, start)| {
        let rest = &lowered.as_bytes()[at + start.len()..];
        let hex = rest.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        hex > 7 || !matches!(rest.get(hex), Some(b'g'..=b'z'))
    })
}

#[cfg(test)]
mod tests;
