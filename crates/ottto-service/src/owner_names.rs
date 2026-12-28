//! The one check for the names of the owner of this Mac: the account's and the
//! home folder's. The two can differ.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Whether a path shows the owner. One whole part of it is one of the two
/// names, or it holds the path of the home folder, as it is or as Claude Code
/// writes a path into the name of a folder. Compared without regard to case, as
/// the disk does. Also true while one of the two is not known.
pub(crate) fn in_path(path: &str) -> bool {
    let (Some(account), Ok(home)) = (account(), crate::snapshot_sync::home_dir()) else {
        return true;
    };
    let path = path.to_lowercase();
    let folder = home.file_name().map(|name| name.to_string_lossy());
    let is_name = |part: &str| {
        part == account.to_lowercase()
            || (folder.as_ref()).is_some_and(|folder| part == folder.to_lowercase())
    };
    let home = home.to_string_lossy().to_lowercase();
    let written: String = (home.chars())
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    path.split(['/', '\\']).any(is_name)
        || (home.len() > 1 && (path.contains(&home) || path.contains(&written)))
}

/// The name of the account this process runs under. By the system and not by
/// `USER`, which can be missing or another one's. An answer is kept while the
/// process runs. Without one the system, which can be slow, is asked again
/// after a while.
pub(crate) fn account() -> Option<&'static str> {
    static NAME: OnceLock<String> = OnceLock::new();
    static ASKED: Mutex<Option<Instant>> = Mutex::new(None);
    const ASK_AGAIN: Duration = Duration::from_secs(60);
    if NAME.get().is_none() {
        let mut asked = ASKED.lock().ok()?;
        if NAME.get().is_none() && asked.is_none_or(|at| at.elapsed() >= ASK_AGAIN) {
            if let Some(user) = ottto_core::session_launch::launch_user() {
                let _ = NAME.set(user.name);
            }
            *asked = Some(Instant::now());
        }
    }
    NAME.get().map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::{account, in_path};
    use std::path::Path;

    /// [safety] Either name as a whole part, and the path of the home folder.
    /// The home folder has another name than the account, in its own process.
    #[test]
    fn a_path_with_either_name_or_the_home_folder_shows_the_owner() {
        const INSIDE: &str = "OWNER_NAMES_TEST";
        if std::env::var_os(INSIDE).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["a_path_with_either_name_or_the_home_folder_shows_the_owner"])
                .env(INSIDE, "1")
                .env("HOME", "/nowhere/Home.Of_Work")
                .env("USER", "someoneelse")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{text}");
            assert!(text.contains("1 passed"), "{text}");
            return;
        }
        for name in [account().unwrap(), "home.of_work"] {
            for name in [name.to_string(), name.to_uppercase()] {
                assert!(in_path(&name));
                assert!(in_path(&format!("{name}/src/a.rs")));
                assert!(in_path(&format!("docs/{name}/a.md")));
                assert!(in_path(&format!("docs\\{name}\\a.md")));
                // Only a home folder file is held back for a part of a word.
                assert!(!in_path(&format!("docs/my{name}list/a.md")));
            }
        }
        assert!(in_path("copy/nowhere/home.of_work2/a.md"));
        assert!(in_path("projects/-nowhere-Home-Of-Work-app/memory/a.md"));
        for path in ["", "AGENTS.md", "docs/plan.md", "someoneelse/a.md"] {
            assert!(!in_path(path), "{path}");
        }
    }

    /// [safety] The folder an app keeps its settings in goes by its path below
    /// the home folder, unless a part of that is a name of the owner.
    #[test]
    fn a_settings_folder_with_a_name_of_the_owner_has_no_label() {
        let owner = account().unwrap();
        let label = |below: &str| {
            let home = Path::new("/nowhere").join(owner);
            crate::context_footprint::checked_home_label(&home.join(below), &home, |_| false)
        };
        assert_eq!(label(""), Ok(Some("~".to_string())));
        assert_eq!(label(".claude"), Ok(Some("~/.claude".to_string())));
        assert_eq!(label(&format!("agents/{owner}/.claude")), Ok(None));
    }
}
