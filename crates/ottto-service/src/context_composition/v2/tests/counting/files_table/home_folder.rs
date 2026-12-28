//! A file of the home folder that is in no repository: its name, and the paths
//! the disk is asked about for it.
use super::super::super::super::file::shows_owner;
use super::other_repositories::{asked, repositories};
use super::*;
use crate::context_counter::files::Place;
use std::collections::BTreeSet;

fn write(root: &Path, file: &str) {
    let file = root.join(file);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, "x").unwrap();
}

/// [safety] A path goes by what is proven about it. What is not stays in the
/// group of files outside, without a name.
#[test]
fn a_file_in_no_repository_has_its_path_below_the_home_folder() {
    let root = repositories();
    let own = repository_hash(&root.join("repo")).unwrap();
    let user = crate::snapshot_sync::home_dir().unwrap();
    let user = user.file_name().unwrap().to_str().unwrap().to_string();
    // Made here, so that the repository holds no such text.
    let key = format!("notes/{}IA{}.md", "AK", "7Q2M".repeat(4));
    let inside_a_word = format!("notes/my{}list.md", user.to_uppercase());
    let as_a_folder = format!("notes/-Users-{user}-work/a.md");
    write(&root, "notes/plan.md");
    std::os::unix::fs::symlink(root.join("notes"), root.join("linked")).unwrap();
    std::os::unix::fs::symlink(root.join("notes/plan.md"), root.join("plan.md")).unwrap();
    let refused = [
        "Library/Notes/a.md",
        "library/Notes/a.md",
        &inside_a_word,
        &as_a_folder,
        &key,
        "notes/a:b.md",
    ];
    for file in refused {
        write(&root, file);
    }
    // In a session with a repository and in one without.
    for own in [Some(own.as_str()), None] {
        let name = |file: &str, labels| asked(&root, file, own, labels).0;
        let plan = name("notes/plan.md", true);
        assert!(plan.0 == Some(Place::Outside));
        assert_eq!(plan.in_home(), Some("notes/plan.md"));
        for file in refused
            .into_iter()
            // Links, and a checkout inside an agent folder reached by one.
            .chain(["linked/plan.md", "plan.md", "agent/tool/src/a.rs"])
        {
            let name = name(file, true);
            assert!(name.0 == Some(Place::Outside) && name.1.is_none(), "{file}");
        }
        assert!(!name("notes/gone.md", true).listed());
        assert!(!name("notes/plan.md", false).listed());
    }
    // A file of a repository is none of the home folder.
    let (name, _) = asked(&root, "other/src/a.rs", None, true);
    assert!(name.0 == Some(Place::Outside) && name.1.is_none());
    // Neither is one above it.
    let above = asked(&root.join("notes"), "../plan.md", None, true).0;
    let beside = root.join("outside/inner/src/a.rs");
    let beside = asked(&root.join("notes"), beside.to_str().unwrap(), None, true).0;
    assert!(above.1.is_none() && beside.1.is_none());
}

/// [safety] The file, each folder above it and its `.git`: what is asked for a
/// file of a repository too. A path that may not go out is only looked for.
#[test]
fn a_home_path_asks_the_disk_about_no_further_path() {
    let root = repositories();
    write(&root, "notes/plan.md");
    let own = repository_hash(&root.join("repo")).unwrap();
    let file = root.join("notes/plan.md");
    let folders = file.ancestors().skip(1);
    let expected: BTreeSet<PathBuf> = folders
        .flat_map(|folder| [folder.to_path_buf(), folder.join(".git")])
        .chain([file.clone()])
        .collect();
    for own in [Some(own.as_str()), None] {
        let (name, all) = asked(&root, "notes/plan.md", own, true);
        assert!(name.in_home().is_some());
        assert_eq!(all, expected);
    }
    write(&root, "Library/a.md");
    let (_, all) = asked(&root, "Library/a.md", None, true);
    assert_eq!(all, BTreeSet::from([root.join("Library/a.md")]));
}

/// [safety] The name of the account can differ from that of its home folder.
#[test]
fn a_path_with_either_name_of_its_owner_is_held_back() {
    let names = ["work", "alex"];
    for path in [
        "notes/alex.md",
        "myAlexList/a.md",
        "WORK/a.md",
        "homework.md",
    ] {
        assert!(shows_owner(path, names), "{path}");
    }
    assert!(!shows_owner("notes/plan.md", names));
    // A name that is not known holds back nothing.
    assert!(!shows_owner("notes/plan.md", ["work", ""]));
}

/// [behaviour] The disk finds an agent's folder by a name in another case.
#[test]
fn an_agent_folder_in_another_case_is_the_agents() {
    let root = repositories();
    for file in [".claude/notes.md", ".Claude/notes.md", ".CODEX/notes.md"] {
        write(&root, file);
        let (name, _) = asked(&root, file, None, true);
        assert!(name.0 == Some(Place::Agent) && name.1.is_none(), "{file}");
    }
}
