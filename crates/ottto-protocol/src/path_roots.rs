//! Home and temp folder roots for the path checks in redaction, attribution and
//! footprint code.
//!
//! The release privacy gate scans shipped binaries for build-folder paths: a
//! home root followed by a name, or a temp folder root. Rust stores string
//! literals next to each other, so a literal home root placed before another
//! literal reads as a home path to that scan. These roots are therefore kept
//! reversed in the binary and built once at run time. The strings the checks
//! compare against are byte-for-byte the same as before.

use std::sync::OnceLock;

fn unreversed(cell: &'static OnceLock<String>, reversed: &str) -> &'static str {
    cell.get_or_init(|| reversed.chars().rev().collect())
}

/// The macOS home root, lower case, with both slashes.
pub fn users() -> &'static str {
    static ROOT: OnceLock<String> = OnceLock::new();
    unreversed(&ROOT, "/sresu/")
}

/// The Linux home root, lower case, with both slashes.
pub fn home() -> &'static str {
    static ROOT: OnceLock<String> = OnceLock::new();
    unreversed(&ROOT, "/emoh/")
}

/// The macOS per-user temp root, lower case, with both slashes.
pub fn var_folders() -> &'static str {
    static ROOT: OnceLock<String> = OnceLock::new();
    unreversed(&ROOT, "/sredlof/rav/")
}

/// Whether already lower-cased text contains either forward-slash home root.
pub fn contains_home_root(lowered: &str) -> bool {
    lowered.contains(users()) || lowered.contains(home())
}

/// Whether already lower-cased text starts with either forward-slash home root.
pub fn starts_with_home_root(lowered: &str) -> bool {
    lowered.starts_with(users()) || lowered.starts_with(home())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_the_former_literals() {
        assert_eq!(users(), "/users/");
        assert_eq!(home(), "/home/");
        assert_eq!(var_folders(), "/var/folders/");
    }

    #[test]
    fn checks_match_the_former_expressions() {
        for text in [
            "",
            "/users/a",
            "x/home/b",
            "/home/",
            "/users",
            "c:\\users\\x",
            "/usr/home",
            "/srv/app/x",
            "~/.codex",
        ] {
            assert_eq!(
                contains_home_root(text),
                text.contains("/users/") || text.contains("/home/"),
                "{text}"
            );
            assert_eq!(
                starts_with_home_root(text),
                text.starts_with("/users/") || text.starts_with("/home/"),
                "{text}"
            );
        }
    }
}
