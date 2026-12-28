//! A file of the home folder that is in no repository: its name, and the paths
//! the disk is asked about for it.
use super::super::super::super::file::{checked_home_path, shows_owner};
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
    let account = ottto_core::session_launch::launch_user().unwrap().name;
    let of_the_account = format!("notes/{}-list.md", account.to_uppercase());
    let as_a_folder = format!("notes/-Users-{user}-work/a.md");
    write(&root, "notes/plan.md");
    std::os::unix::fs::symlink(root.join("notes"), root.join("linked")).unwrap();
    std::os::unix::fs::symlink(root.join("notes/plan.md"), root.join("plan.md")).unwrap();
    let refused = [
        "Library/Notes/a.md",
        "library/Notes/a.md",
        &inside_a_word,
        &of_the_account,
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
        "notes/deep/down/alex/plan.md",
        "notes/deep/down/work/plan.md",
    ] {
        assert!(shows_owner(path, names), "{path}");
    }
    assert!(!shows_owner("notes/plan.md", names));
}

/// [safety] The account's name is the system's, whatever `USER` says, and the
/// home folder can have another one. Each setting has a process of its own.
#[test]
fn neither_name_of_the_owner_goes_out_whatever_user_says() {
    const INSIDE: &str = "HOME_PATH_OWNER_TEST";
    if std::env::var_os(INSIDE).is_none() {
        for user in [None, Some(""), Some("someoneelse")] {
            let mut test = std::process::Command::new(std::env::current_exe().unwrap());
            test.args(["neither_name_of_the_owner_goes_out_whatever_user_says"])
                .env(INSIDE, "1")
                .env("HOME", "/nowhere/HomeOfWork")
                .env_remove("USER");
            if let Some(user) = user {
                test.env("USER", user);
            }
            let output = test.output().unwrap();
            let text = String::from_utf8_lossy(&output.stdout).to_string();
            assert!(output.status.success(), "{user:?}: {text}");
            assert!(text.contains("1 passed"), "{user:?}: {text}");
        }
        return;
    }
    let account = ottto_core::session_launch::launch_user().unwrap().name;
    for name in [account.as_str(), "homeofwork"] {
        for name in [name.to_string(), name.to_uppercase()] {
            for path in [
                format!("{name}/plan.md"),
                format!("notes/{name}.md"),
                format!("notes/deep/down/{name}/plan.md"),
                format!("notes/deep/my{name}list/plan.md"),
            ] {
                assert!(checked_home_path(&path).is_none(), "{path}");
            }
        }
    }
    assert!(checked_home_path("notes/plan.md").is_some());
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

/// [safety] A path through a link and then `..` is shortened before the disk is
/// asked. It never gives a name with names off, nor that of a file outside the
/// home folder or of `Library`.
#[test]
fn a_link_and_a_step_back_name_no_file_outside_the_home_folder() {
    let top = repositories();
    let home = top.join("own");
    for file in [
        "own/plan.md",
        "own/Library/app.md",
        "own/Library/Notes/a.md",
        "away/deep/a.md",
        "away/plan.md",
        "away/secret.md",
    ] {
        write(&top, file);
    }
    for (to, link) in [("away/deep", "link"), ("own/Library/Notes", "jump")] {
        std::os::unix::fs::symlink(top.join(to), home.join(link)).unwrap();
    }
    let full = home.to_str().unwrap();
    for (path, expected) in [
        // Another file of this name was read: the name is of the home folder.
        ("link/../plan.md", Some("plan.md")),
        ("link/../secret.md", None),
        ("link/../../away/secret.md", None),
        ("link/a.md", None),
        ("jump/../app.md", None),
        ("jump/../Library/app.md", None),
    ] {
        for line in [
            format!("cat ~/{path}"),
            format!("cat {path}"),
            format!("cat {full}/{path}"),
            format!(
                "cd ~/{} && cat {}",
                path.split_once('/').unwrap().0,
                path.split_once('/').unwrap().1
            ),
        ] {
            for labels in [true, false] {
                let mut cache = GitRootCache::v2();
                cache.home = Some(home.clone());
                let mut names = Names::Resolve {
                    cache: &mut cache,
                    repository_hash: None,
                };
                let output = crate::composition_kinds::shell::shell_output(&line, Some(&home));
                let paths: Vec<_> = output.segments.iter().flat_map(|one| &one.paths).collect();
                assert!(!paths.is_empty(), "{line}");
                for raw in paths {
                    let name = names.file_name(raw, labels);
                    let found = name.in_home();
                    assert!(
                        found.is_none() || (labels && found == expected),
                        "{line}: {found:?}"
                    );
                    assert!(found.is_some() || name.1.is_none(), "{line}");
                    if labels && line.starts_with("cat ~") {
                        assert_eq!(found, expected, "{line}");
                    }
                }
            }
        }
    }
}
