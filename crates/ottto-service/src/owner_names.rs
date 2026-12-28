//! The one check for the names of the owner of this Mac: the account's and the
//! home folder's. The two can differ.

use std::path::{Path, PathBuf};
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

/// What a home folder is called where the name of a folder or of a repository
/// goes out: its own name is a person's. With `None` it goes without a name.
pub(crate) const HOME_LABEL: Option<&str> = Some("Home folder");

/// The name a folder goes by. One inside a home folder keeps its own.
pub(crate) fn folder_name(folder: &Path) -> Option<&str> {
    if is_home(folder) {
        return HOME_LABEL;
    }
    folder.file_name()?.to_str()
}

/// Whether a folder is the home folder of this process or of another account.
pub(crate) fn is_home(folder: &Path) -> bool {
    use ottto_protocol::path_roots::{home, users};
    let own = crate::snapshot_sync::home_dir().ok();
    let own = own.filter(|own| own.parent().is_some());
    let (folder, on_disk) = places(folder);
    let of_account = |place: &Path| {
        [users(), home()]
            .into_iter()
            .any(|root| place.parent() == Some(Path::new(root)) && !place.ends_with("shared"))
    };
    of_account(&folder)
        || on_disk.as_deref().is_some_and(of_account)
        || own.is_some_and(|own| {
            places(&own).0 == folder || own.canonicalize().is_ok_and(|own| places(&own).0 == folder)
        })
}

/// Whether a repository's id is that of one in the home folder of this process.
pub(crate) fn is_home_repository(hash: &str) -> bool {
    let git = crate::snapshot_sync::home_dir().map(|home| home.join(".git"));
    let git = git.ok().and_then(|git| git.canonicalize().ok());
    git.is_some_and(|git| {
        crate::context_footprint::sha256_hex(&[git.to_string_lossy().as_ref()]) == hash
    })
}

/// A folder in lower case, as the disk compares it, without the system's own
/// prefix, and what it is below the top folder of another disk.
pub(crate) fn places(folder: &Path) -> (PathBuf, Option<PathBuf>) {
    let folder = PathBuf::from(folder.to_string_lossy().to_lowercase());
    let folder = match folder.strip_prefix("/system/volumes/data") {
        Ok(rest) => Path::new("/").join(rest),
        Err(_) => folder,
    };
    let on_disk = folder.strip_prefix("/volumes").ok().map(|rest| {
        let inside: PathBuf = rest.components().skip(1).collect();
        Path::new("/").join(inside)
    });
    (folder, on_disk)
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
    use super::{account, folder_name, in_path, is_home, HOME_LABEL};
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
        // As a folder: this home folder and that of any account, not one inside.
        let users = ottto_protocol::path_roots::users();
        let server = ottto_protocol::path_roots::home();
        for home in [
            "/nowhere/home.of_work".to_string(),
            "/nowhere/Home.Of_Work/".to_string(),
            format!("{users}alex"),
            format!("{server}alex"),
            format!("/System/Volumes/Data{users}alex"),
            format!("/Volumes/Disk{users}alex"),
        ] {
            assert_eq!(folder_name(Path::new(&home)), HOME_LABEL, "{home}");
        }
        for (folder, name) in [
            ("/nowhere/Home.Of_Work/project".to_string(), "project"),
            ("/nowhere/Home.Of_Work/git/alex".to_string(), "alex"),
            (format!("{users}alex/project"), "project"),
            (format!("{users}Shared"), "Shared"),
        ] {
            assert_eq!(folder_name(Path::new(&folder)), Some(name), "{folder}");
        }
        assert!(!is_home(Path::new("")) && !is_home(Path::new("/")));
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
