//! The one check for the names of the owner of this Mac: the account's and the
//! home folder's. The two can differ.

use crate::key_shapes::holds_key;
use ottto_core::session_launch::launch_user;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use unicode_normalization::UnicodeNormalization;

/// Whether a path may not go out: it holds the shape of a key or shows the
/// owner.
pub(crate) fn stays_local(path: &str) -> bool {
    holds_key(path) || in_path(path)
}

/// Whether a path shows the owner. Also true while the owner is not known.
pub(crate) fn in_path(path: &str) -> bool {
    homes().is_none_or(|(account, homes)| {
        let path = folded(path);
        homes.iter().any(|home| shows(&path, account, home))
    })
}

/// Whether a name of the owner stands anywhere in a path, also inside a longer
/// word. Also true while one of them is not known.
pub(crate) fn inside_path(path: &str) -> bool {
    crate::snapshot_sync::home_dir().is_err()
        || homes().is_none_or(|(account, homes)| inside(path, account, &homes))
}

fn inside(path: &str, account: &str, homes: &[PathBuf]) -> bool {
    let path = folded(path);
    let holds = |name: &str| path.contains(&folded(name));
    holds(account)
        || homes.iter().any(|home| {
            let name = home.file_name().and_then(|name| name.to_str());
            name.is_none_or(holds)
        })
}

/// One whole part of the path is one of the two names, or it holds the path of
/// the home folder, as it is or as an app writes a path into the name of a
/// folder. A name also counts without the spaces around it, which it loses on
/// its way out.
fn shows(path: &str, account: &str, home: &Path) -> bool {
    let folder = home.file_name().map(|name| name.to_string_lossy());
    let names = [Some(folded(account)), folder.as_deref().map(folded)];
    let is_name = |part: &str| {
        let same =
            |name: &String| part == name || (!part.trim().is_empty() && part.trim() == name.trim());
        names.iter().flatten().any(same)
    };
    let home = home.to_string_lossy();
    // An accent is one dash or two, by how the folder's name has it.
    let written = [home.to_string(), home.nfc().collect(), home.nfd().collect()]
        .map(|home: String| home.replace(|c: char| !c.is_ascii_alphanumeric(), "-"))
        .map(|form| form.to_lowercase());
    let home = folded(&home);
    let slashes = home.replace('/', "-");
    path.split(['/', '\\']).any(is_name)
        || (home.len() > 1
            && ([&home, &slashes].into_iter().chain(&written)).any(|form| path.contains(form)))
}

/// A text as names are compared: without regard to case and to how an accent is
/// written.
fn folded(text: &str) -> String {
    text.nfc().collect::<String>().to_lowercase()
}

/// The name of the account this process runs under, when the system tells it.
#[cfg(test)]
pub(crate) fn account() -> Option<&'static str> {
    owner().map(|owner| owner.account.as_str())
}

/// The account, and its home folders with the one this process was given.
fn homes() -> Option<(&'static str, Vec<PathBuf>)> {
    let owner = owner()?;
    let mut homes = owner.homes.clone();
    let given = crate::snapshot_sync::home_dir().ok();
    let known = |given: &PathBuf| {
        homes
            .iter()
            .any(|home| home.as_os_str() == given.as_os_str())
    };
    let given = given.filter(|given| !known(given));
    homes.extend(given);
    Some((&owner.account, homes))
}

struct Owner {
    account: String,
    /// The account's home folder as the system names it, and it and the one
    /// this process was given as they are on the disk.
    homes: Vec<PathBuf>,
}

impl Owner {
    /// `None` when the system or the disk gives no answer.
    fn ask() -> Option<Self> {
        let user = launch_user()?;
        let given = crate::snapshot_sync::home_dir().ok();
        let mut homes = vec![user.home.clone()];
        for home in given.iter().chain([&user.home]) {
            match home.canonicalize() {
                Ok(real) if !homes.contains(&real) => homes.push(real),
                Ok(_) => {}
                // No folder, and not a link to one that is away.
                Err(_) if home.symlink_metadata().is_err() => {}
                Err(_) => return None,
            }
        }
        Some(Self {
            account: user.name,
            homes,
        })
    }
}

/// The owner by the system and not by `USER`, which can be missing or another
/// one's. The system and the disk, which can be slow, are asked in a thread of
/// its own, once at a time. Nobody waits longer than a moment, and without an
/// answer they are asked again after a while.
fn owner() -> Option<&'static Owner> {
    static OWNER: OnceLock<Owner> = OnceLock::new();
    static ASKED: Mutex<Option<(Instant, Receiver<()>)>> = Mutex::new(None);
    const LONGEST_WAIT: Duration = Duration::from_secs(2);
    const ASK_AGAIN: Duration = Duration::from_secs(60);
    if OWNER.get().is_none() {
        let mut asked = ASKED.lock().ok()?;
        let ask = asked.as_ref().is_none_or(|(at, answer)| {
            at.elapsed() >= ASK_AGAIN && answer.try_recv() != Err(TryRecvError::Empty)
        });
        if OWNER.get().is_none() && ask {
            let (done, answer) = channel();
            // Without a thread there is no answer, as when the system has none.
            let _ = std::thread::Builder::new().spawn(move || {
                if let Some(owner) = Owner::ask() {
                    let _ = OWNER.set(owner);
                }
                let _ = done.send(());
            });
            let _ = answer.recv_timeout(LONGEST_WAIT);
            *asked = Some((Instant::now(), answer));
        }
    }
    OWNER.get()
}

#[cfg(test)]
mod tests {
    use super::{account, folded, in_path, inside, shows};
    use std::path::Path;

    /// [safety] Either name as a whole part, and the path of the home folder.
    #[test]
    fn a_path_with_either_name_or_the_home_folder_shows_the_owner() {
        let shows = |path: &str, account, home| shows(&folded(path), account, Path::new(home));
        let shown = |path: &str| shows(path, "Amy", "/nowhere/Home.Of_Work");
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
            assert!(shows(path, "zoe", "/nowhere/ Amy"), "{path}");
        }
        // A name of nothing but a space is only itself.
        assert!(shows("docs/ /a.md", "zoe", "/nowhere/ "));
        assert!(!shows("/docs/a.md", "zoe", "/nowhere/ "));
        // An accent as one letter or as two.
        for (name, path) in [
            ("Zo\u{e9}", "docs/ZOE\u{301}/a.md"),
            ("Zoe\u{301}", "docs/zo\u{e9}"),
        ] {
            assert!(shows(path, name, "/nowhere/home"), "{path}");
        }
        for (home, path) in [
            ("/nowhere/Zo\u{e9}", "a/-nowhere-Zo--app/b.md"),
            ("/nowhere/Zo\u{e9}", "a/-nowhere-Zoe--app/b.md"),
            ("/nowhere/E\u{301}lo\u{eb}", "a/-nowhere-E-lo--app/b.md"),
            ("/nowhere/Wei\u{df}", "a/-nowhere-Wei--app/b.md"),
            ("/nowhere/Wei\u{df}", "docs/WEI\u{1e9e}/a.md"),
        ] {
            assert!(shows(path, "amy", home), "{path}");
        }
        // Without a folder of its own, only the account has a name.
        assert!(shows("docs/amy/a.md", "amy", "/"));
        assert!(!shows("docs/a.md", "amy", "/"));
    }

    /// [safety] The name of the account can differ from that of its home folder,
    /// and the home folder can have more than one.
    #[test]
    fn a_name_inside_a_word_is_found_for_a_file_of_the_home_folder() {
        let homes = ["/nowhere/Work", "/elsewhere/Zo\u{e9}"].map(Into::into);
        for path in [
            "notes/alex.md",
            "myAlexList/a.md",
            "WORK/a.md",
            "homework.md",
            "notes/deep/down/alex/plan.md",
            "notes/zoe\u{301}.md",
        ] {
            assert!(inside(path, "alex", &homes), "{path}");
        }
        assert!(!inside("notes/plan.md", "alex", &homes));
        assert!(inside("notes/plan.md", "alex", &["/".into()]));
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
