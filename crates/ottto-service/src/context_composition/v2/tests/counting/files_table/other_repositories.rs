//! A file of another repository than the session's: its name, the paths the
//! disk is asked about for it, and the lists it is in.
use super::*;
use crate::composition_kinds::ASKED;
use crate::context_counter::files::{Name, Place};

/// `folders`, with a second repository `other`, its linked worktree `side`
/// and a checkout inside an agent folder.
pub(super) fn repositories() -> PathBuf {
    let root = folders();
    for checkout in ["other", ".claude/tool"] {
        for part in ["objects", "refs"] {
            fs::create_dir_all(root.join(checkout).join(".git").join(part)).unwrap();
        }
        fs::write(root.join(checkout).join(".git/HEAD"), "x").unwrap();
    }
    let linked = root.join("other/.git/worktrees/side");
    fs::create_dir_all(&linked).unwrap();
    fs::write(linked.join("HEAD"), "x").unwrap();
    fs::write(linked.join("commondir"), "../..\n").unwrap();
    for file in [
        "other/src/a.rs",
        "other/src/a:b.rs",
        "side/src/a.rs",
        ".claude/tool/src/a.rs",
    ] {
        let file = root.join(file);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "x").unwrap();
    }
    let pointer = format!("gitdir: {}\n", linked.display());
    fs::write(root.join("side/.git"), pointer).unwrap();
    std::os::unix::fs::symlink(root.join("other/src"), root.join("other/linked")).unwrap();
    std::os::unix::fs::symlink(root.join(".claude"), root.join("agent")).unwrap();
    root
}

fn id(checkout: &Path) -> String {
    repository_hash(checkout).unwrap()
}

/// A file's name in a new scan, and the paths the disk was asked about.
pub(super) fn asked(
    root: &Path,
    file: &str,
    own: Option<&str>,
    labels: bool,
) -> (Name, BTreeSet<PathBuf>) {
    let mut cache = GitRootCache::v2();
    cache.home = Some(root.to_path_buf());
    let mut names = Names::Resolve {
        cache: &mut cache,
        repository_hash: own,
    };
    ASKED.take();
    let name = names.file_name(root.join(file).to_str().unwrap(), labels);
    (name, ASKED.take())
}

#[test]
fn a_file_of_another_repository_has_that_repository_and_its_path_there() {
    let root = repositories();
    let own = id(&root.join("repo"));
    let other = id(&root.join("other"));
    let named = Some([other.as_str(), "other", "src/a.rs"]);
    for (file, place, elsewhere) in [
        ("other/src/a.rs", Some(Place::Outside), named),
        // A linked worktree is the same repository.
        ("side/src/a.rs", Some(Place::Outside), named),
        // Neither a link nor a name with a colon proves a path.
        ("other/linked/a.rs", Some(Place::Outside), None),
        ("other/src/a:b.rs", Some(Place::Outside), None),
        ("other/src/gone.rs", None, None),
        (".claude/tool/src/a.rs", Some(Place::Agent), None),
        // The checkout really lies in the agent folder.
        ("agent/tool/src/a.rs", Some(Place::Outside), None),
    ] {
        let (name, _) = asked(&root, file, Some(&own), true);
        assert!(name.0 == place, "{file}");
        assert_eq!(name.elsewhere(), elsewhere, "{file}");
        assert_eq!(name.1.is_some(), elsewhere.is_some(), "{file}");
    }
    let (name, _) = asked(&root, "repo/src/a.rs", Some(&own), true);
    assert_eq!(name.1.as_deref(), Some("src/a.rs"));
    assert!(name.0.is_none() && name.elsewhere().is_none());

    // The home folder as a checkout, and a worktree of it: only the group.
    for part in ["objects", "refs", "worktrees/away"] {
        fs::create_dir_all(root.join(".git").join(part)).unwrap();
    }
    fs::write(root.join(".git/HEAD"), "x").unwrap();
    let linked = root.join(".git/worktrees/away");
    fs::write(linked.join("HEAD"), "x").unwrap();
    fs::write(linked.join("commondir"), "../..\n").unwrap();
    fs::create_dir_all(root.join("away/src")).unwrap();
    fs::write(root.join("away/src/a.rs"), "x").unwrap();
    let pointer = format!("gitdir: {}\n", linked.display());
    fs::write(root.join("away/.git"), pointer).unwrap();
    for file in ["outside/inner/src/a.rs", "away/src/a.rs"] {
        let (name, _) = asked(&root, file, Some(&own), true);
        assert!(name.0 == Some(Place::Outside) && name.1.is_none(), "{file}");
    }
}

/// The paths are written out: the file, each folder up to the checkout and its
/// `.git`, the entries that make a git folder one, and for a linked worktree
/// its git folder and its main checkout. A name takes no other.
#[test]
fn a_name_in_another_repository_asks_the_disk_about_no_further_path() {
    let root = repositories();
    let own = id(&root.join("repo"));
    let paths = |all: &[&str]| all.iter().map(|p| root.join(p)).collect::<BTreeSet<_>>();
    let checkout = paths(&[
        "other/src/a.rs",
        "other/src",
        "other/src/.git",
        "other",
        "other/.git",
        "other/.git/HEAD",
        "other/.git/commondir",
        "other/.git/objects",
        "other/.git/refs",
    ]);
    let (name, all) = asked(&root, "other/src/a.rs", Some(&own), true);
    assert!(name.elsewhere().is_some());
    assert_eq!(all, checkout);
    // The session's own repository is found by the same questions.
    let (name, all) = asked(
        &root,
        "other/src/a.rs",
        Some(&id(&root.join("other"))),
        true,
    );
    assert!(name.0.is_none() && name.1.is_some());
    assert_eq!(all, checkout);

    let (name, all) = asked(&root, "side/src/a.rs", Some(&own), true);
    assert!(name.elsewhere().is_some());
    let linked = "other/.git/worktrees/side";
    let shared = |entry: &str| format!("{linked}/../../{entry}");
    assert_eq!(
        all,
        paths(&[
            "side/src/a.rs",
            "side/src",
            "side/src/.git",
            "side",
            "side/.git",
            linked,
            &format!("{linked}/HEAD"),
            &format!("{linked}/commondir"),
            &shared("objects"),
            &shared("refs"),
            &shared(""),
            "other",
        ])
    );

    // A session without a repository names none, and opens no git folder.
    let (name, all) = asked(&root, "other/src/a.rs", None, true);
    assert!(name.0 == Some(Place::Outside) && name.1.is_none());
    assert_eq!(
        all,
        checkout
            .into_iter()
            .filter(|p| !p.starts_with(root.join("other/.git/")))
            .chain(paths(&["other/.git"]))
            .collect()
    );
    // Without names, nothing is asked and nothing is kept.
    let (name, all) = asked(&root, "other/src/a.rs", Some(&own), false);
    assert!(!name.listed() && all.is_empty());
}

/// Texts that may not go out as a repository's name.
#[test]
fn a_repository_whose_folder_name_is_refused_leaves_its_files_outside() {
    // Made here, so that the repository holds no such text.
    let key = format!("{}IA{}", "AK", "7Q2M".repeat(4));
    let user = crate::snapshot_sync::home_dir().unwrap();
    let user = user.file_name().unwrap().to_str().unwrap();
    let long = "a".repeat(65);
    let uuid = format!("copy-{}-4000-8000-{}", "1234abcd-0000", "0".repeat(12));
    for refused in [
        long.as_str(),
        &uuid,
        key.as_str(),
        user,
        "bearer tools",
        "two  spaces",
        "a:b",
    ] {
        let root = repositories();
        let own = id(&root.join("repo"));
        fs::rename(root.join("other"), root.join(refused)).unwrap();
        let file = format!("{refused}/src/a.rs");
        let (name, _) = asked(&root, &file, Some(&own), true);
        assert!(
            name.0 == Some(Place::Outside) && name.1.is_none(),
            "{refused}"
        );
    }
}

/// The instruction files at a window's start, and the daily list.
#[test]
fn only_the_file_table_names_another_repository() {
    let root = repositories();
    let own = id(&root.join("repo"));
    for folder in ["repo", "other"] {
        fs::write(root.join(folder).join("AGENTS.md"), "x").unwrap();
    }
    let mut cache = GitRootCache::v2();
    cache.home = Some(root.clone());
    let mut names = Names::Resolve {
        cache: &mut cache,
        repository_hash: Some(&own),
    };
    let path = |folder: &str| root.join(folder).join("AGENTS.md").display().to_string();
    // The table's own answer is known first, and changes neither.
    assert!(names.file_name(&path("other"), true).elsewhere().is_some());
    assert_eq!(names.repository_path(&path("other")), None);
    assert_eq!(
        names.repository_path(&path("repo")).as_deref(),
        Some("AGENTS.md")
    );
    assert_eq!(names.name(&path("other")).as_deref(), Some("AGENTS.md"));
}

#[test]
fn a_session_keeps_the_name_apart_from_its_own_files() {
    let root = repositories();
    let other = root.join("other/src/a.rs");
    let calls = [read("src/a.rs"), read(other.to_str().unwrap())];
    // The shorter list has paths of the session's own repository only.
    assert_eq!(
        claude(&root, &calls),
        [row(None, "rs", 1, 10), row(Some("src/a.rs"), "rs", 1, 10)]
    );
}
