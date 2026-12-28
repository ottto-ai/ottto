//! The one check for the names of the owner of this Mac: the account's and the
//! home folder's. The two can differ.

use crate::key_shapes::holds_key;
use ottto_core::session_launch::{launch_user, LaunchUser};
use std::path::{Path, PathBuf};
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
    owner().is_none_or(|owner| {
        let home = crate::snapshot_sync::home_dir();
        let home = home.as_ref().unwrap_or(&owner.user.home);
        shows(path, &owner.user.name, home)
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

/// What a home folder is called where the name of a folder or of a repository
/// goes out: its own name is a person's. With `None` it goes without a name.
pub(crate) const HOME_LABEL: Option<&str> = Some("Home folder");

/// The name a folder goes by. One inside a home folder keeps its own. The disk
/// is asked only about a folder with a name of the owner: it can be a link.
pub(crate) fn folder_name(folder: &Path) -> Option<&str> {
    let name = folder.file_name()?.to_str()?;
    let at_home = is_home(folder)
        || (names_owner(name) && folder.canonicalize().is_ok_and(|real| is_home(&real)));
    if at_home {
        HOME_LABEL
    } else {
        Some(name)
    }
}

/// Whether a name is the account's or a home folder's. Also true while the
/// account is not known.
fn names_owner(name: &str) -> bool {
    owner().is_none_or(|owner| {
        shows(name, &owner.user.name, &owner.user.home)
            || own_homes().any(|home| shows(name, &owner.user.name, &home))
    })
}

/// Whether a folder is the home folder of this process or of any account, by
/// its path alone.
pub(crate) fn is_home(folder: &Path) -> bool {
    use ottto_protocol::path_roots::{home, users};
    let (folder, on_disk) = places(folder);
    let of_account = |place: &Path| {
        let root = place.parent();
        let in_users = [users(), home()]
            .iter()
            .any(|top| root == Some(Path::new(top)));
        in_users && place.file_name().is_some_and(|name| name != "shared")
    };
    of_account(&folder)
        || on_disk.as_deref().is_some_and(of_account)
        || own_homes().any(|own| places(&own).0 == folder)
}

/// The home folder this process was given and those of its account.
fn own_homes() -> impl Iterator<Item = PathBuf> {
    let given = crate::snapshot_sync::home_dir().ok();
    let homes = owner().map_or(&[][..], |owner| &owner.homes);
    let homes = given.into_iter().chain(homes.iter().cloned());
    homes.filter(|home| home.parent().is_some())
}

/// A saved name of a folder as it goes out. None goes while the account is not
/// known.
pub(crate) fn saved_name(saved: Option<String>, home: bool) -> Option<String> {
    owner()?;
    if home {
        saved.and(HOME_LABEL.map(str::to_string))
    } else {
        saved
    }
}

/// `saved_name` for a repository's. One in a home folder is known by its id, also
/// when it is no longer there.
pub(crate) fn repository_name(saved: Option<String>, hash: Option<&str>) -> Option<String> {
    let of_home = |hash: &str| {
        own_homes().any(|home| {
            let git = home.join(".git");
            crate::context_footprint::sha256_hex(&[git.to_string_lossy().as_ref()]) == hash
        })
    };
    let home = saved.is_some() && hash.is_some_and(of_home);
    saved_name(saved, home)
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

/// The name of the account this process runs under, when the system tells it.
pub(crate) fn account() -> Option<&'static str> {
    owner().map(|owner| owner.user.name.as_str())
}

struct Owner {
    user: LaunchUser,
    /// The account's home folder as it is written, and it and the one this
    /// process was given as they are on the disk.
    homes: Vec<PathBuf>,
}

impl Owner {
    fn ask() -> Option<Self> {
        let user = launch_user()?;
        let given = crate::snapshot_sync::home_dir().ok();
        let mut homes = vec![user.home.clone()];
        homes.extend(user.home.canonicalize().ok());
        homes.extend(given.and_then(|given| given.canonicalize().ok()));
        Some(Self { user, homes })
    }
}

/// The account by the system and not by `USER`, which can be missing or another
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
    use super::{account, folder_name, in_path, is_home, shows, HOME_LABEL};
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

    /// [safety] The home folder of any account goes by one name, a folder inside
    /// one by its own.
    #[test]
    fn a_home_folder_goes_by_one_name() {
        let users = ottto_protocol::path_roots::users();
        let server = ottto_protocol::path_roots::home();
        for home in [
            format!("{users}amy"),
            format!("{users}Amy/"),
            format!("{server}amy"),
            format!("/System/Volumes/Data{users}amy"),
            format!("/Volumes/Disk{users}amy"),
        ] {
            assert_eq!(folder_name(Path::new(&home)), HOME_LABEL, "{home}");
        }
        for (folder, name) in [
            (format!("{users}amy/project"), "project"),
            (format!("{users}amy/git/amy"), "amy"),
            (format!("{users}Shared"), "Shared"),
        ] {
            assert_eq!(folder_name(Path::new(&folder)), Some(name), "{folder}");
        }
        for folder in ["", "/", &format!("{users}..")] {
            assert!(!is_home(Path::new(folder)), "{folder}");
        }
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
