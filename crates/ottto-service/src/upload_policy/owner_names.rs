//! The one check for the names of the owner of this Mac: the account's and the
//! home folder's. The two can differ.

use crate::key_shapes::holds_key;
use ottto_core::session_launch::{launch_user, LaunchUser};
use std::path::Path;
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Whether a path may not go out: it holds the shape of a key or shows the
/// owner.
pub(crate) fn stays_local(path: &str) -> bool {
    holds_key(path) || in_path(path)
}

/// Whether a path shows the owner. Also true while the account is not known.
pub(crate) fn in_path(path: &str) -> bool {
    user().is_none_or(|user| {
        let home = crate::snapshot_sync::home_dir();
        shows(path, &user.name, home.as_ref().unwrap_or(&user.home))
    })
}

/// One whole part of the path is one of the two names, or it holds the path of
/// the home folder, as it is or as an app writes a path into the name of a
/// folder. Compared without regard to case, as the disk does, and without the
/// spaces around a name, which it loses on its way out.
fn shows(path: &str, account: &str, home: &Path) -> bool {
    let path = path.to_lowercase();
    let account = account.to_lowercase();
    let folder = home
        .file_name()
        .map(|name| name.to_string_lossy().to_lowercase());
    let is_name =
        |part: &str| part == account.trim() || folder.as_deref().map(str::trim) == Some(part);
    let home = home.to_string_lossy().to_lowercase();
    let dashes = |kept: fn(char) -> bool| home.replace(|c: char| !kept(c), "-");
    let written = [dashes(|c| c != '/'), dashes(|c| c.is_ascii_alphanumeric())];
    path.split(['/', '\\']).map(str::trim).any(is_name)
        || (home.len() > 1
            && (path.contains(&home) || written.iter().any(|form| path.contains(form))))
}

/// The name of the account this process runs under, when the system tells it.
pub(crate) fn account() -> Option<&'static str> {
    user().map(|user| user.name.as_str())
}

/// The account by the system and not by `USER`, which can be missing or another
/// one's. The system, which can be slow, is asked in a thread of its own, once
/// at a time. Nobody waits longer than a moment, and without an answer it is
/// asked again after a while.
fn user() -> Option<&'static LaunchUser> {
    static USER: OnceLock<LaunchUser> = OnceLock::new();
    static ASKED: Mutex<Option<(Instant, Receiver<()>)>> = Mutex::new(None);
    const LONGEST_WAIT: Duration = Duration::from_secs(2);
    const ASK_AGAIN: Duration = Duration::from_secs(60);
    if USER.get().is_none() {
        let mut asked = ASKED.lock().ok()?;
        let ask = asked.as_ref().is_none_or(|(at, answer)| {
            at.elapsed() >= ASK_AGAIN && answer.try_recv() != Err(TryRecvError::Empty)
        });
        if USER.get().is_none() && ask {
            let (done, answer) = channel();
            // Without a thread there is no answer, as when the system has none.
            let _ = std::thread::Builder::new().spawn(move || {
                if let Some(user) = launch_user() {
                    let _ = USER.set(user);
                }
                let _ = done.send(());
            });
            let _ = answer.recv_timeout(LONGEST_WAIT);
            *asked = Some((Instant::now(), answer));
        }
    }
    USER.get()
}

#[cfg(test)]
mod tests {
    use super::{account, in_path, shows};
    use std::path::Path;

    /// [safety] Either name as a whole part, and the path of the home folder.
    #[test]
    fn a_path_with_either_name_or_the_home_folder_shows_the_owner() {
        let shown = |path: &str| shows(path, "Amy", Path::new("/nowhere/Home.Of_Work"));
        for path in [
            "amy",
            "AMY/src/a.rs",
            "docs/amy",
            "docs\\amy\\a.md",
            "docs/ amy /a.md",
            "home.of_work/a.md",
            "docs/Home.Of_Work",
            "copy/nowhere/home.of_work2/a.md",
            "projects/-nowhere-Home-Of-Work-app/memory/a.md",
            "logs/-nowhere-home.of_work2/a.md",
        ] {
            assert!(shown(path), "{path}");
        }
        // A part of a word holds back only a file of the home folder.
        for path in [
            "",
            "AGENTS.md",
            "docs/plan.md",
            "amy.md",
            "myamylist/a.md",
            "home/a.md",
        ] {
            assert!(!shown(path), "{path}");
        }
        // A name with a space of its own, as the disk has it and as it goes out.
        for path in ["docs/ Amy/a.md", "docs/Amy/a.md"] {
            assert!(shows(path, "zoe", Path::new("/nowhere/ Amy")), "{path}");
        }
        // Without a folder of its own, only the account has a name.
        assert!(shows("docs/amy/a.md", "amy", Path::new("/")));
        assert!(!shows("docs/a.md", "amy", Path::new("/")));
    }

    /// [safety] `USER` is not asked, and a missing `HOME` hides nothing else.
    #[test]
    fn the_account_is_the_one_the_system_names() {
        const INSIDE: &str = "OWNER_NAMES_TEST";
        let Ok(expected) = std::env::var(INSIDE) else {
            let name = std::process::Command::new("/usr/bin/id")
                .arg("-un")
                .output();
            let name = String::from_utf8(name.unwrap().stdout).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["the_account_is_the_one_the_system_names"])
                .env(INSIDE, name.trim())
                .env("USER", "someoneelse")
                .env_remove("HOME")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{text}");
            assert!(text.contains("1 passed"), "{text}");
            return;
        };
        assert_eq!(account(), Some(expected.as_str()));
        assert!(in_path(&format!("docs/{expected}/a.md")));
        assert!(!in_path("docs/someoneelse/a.md"));
    }
}
