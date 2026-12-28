//! A file named from the root of a checkout (`git show`) or from the home
//! folder goes through the same look at the disk as a full path.
use super::*;

/// A command run in `repo`, the name in the window's list and the one in the
/// daily list. The home folder is the one that holds `repo`.
const COMMANDS: [(&str, Option<&str>, Option<&str>); 72] = [
    ("git show main:src/a.rs", Some("src/a.rs"), Some("src/a.rs")),
    // From the root, whatever folder of the checkout git runs in.
    (
        "cd src && git show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "git -C src show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "D=src; cd $D; git show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    ("cd src && git show main:a.rs", None, None),
    (
        "cd ~/repo && git show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "cd ~/repo; cd src; git show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "git -C ~/repo/src show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    ("cd ~ && git show main:src/a.rs", None, None),
    // From the folder git runs in.
    (
        "cd src && git show main:./a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "cd src && git show main:../src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "cd ~/repo/src && git show main:./a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    ("cd src || cd ..; git show main:./src/a.rs", None, None),
    // Only in the other version.
    ("git show main:src/gone.rs", None, None),
    // The words before the colon look like a path.
    ("git show src/a.rs:gone.rs", None, None),
    // Another repository, then folders in none.
    ("cd ../other && git show main:src/a.rs", None, Some("a.rs")),
    ("cd ../outside/inner && git show main:src/a.rs", None, None),
    ("cd linked && git show main:src/a.rs", None, None),
    ("cd missing; git show main:src/a.rs", None, None),
    // The folder is not known.
    ("cd \"$DIR\" && git show main:src/a.rs", None, None),
    ("git -C \"$DIR\" show main:src/a.rs", None, None),
    ("git --git-dir=../other/.git show main:src/a.rs", None, None),
    ("git --git-dir ../other/.git show main:src/a.rs", None, None),
    (
        "git --git-dir=../other/.git -C ~/repo show main:src/a.rs",
        None,
        None,
    ),
    ("git -C \"$DIR\" show main:~/repo/src/a.rs", None, None),
    // Git shows no file, or the word is a flag's.
    ("git show -S 'main:src/a.rs' HEAD", None, None),
    ("F=-S; git show $F main:src/a.rs HEAD", None, None),
    ("git cat-file -t main:src/a.rs", None, None),
    // The command leaves open which folder applies.
    ("cd src || cd ..; git show main:src/a.rs", None, None),
    ("cd src ||\n cd ..; git show main:src/a.rs", None, None),
    ("(cd src && ls); git show main:src/a.rs", None, None),
    ("if x; then cd src; fi; git show main:src/a.rs", None, None),
    (
        "if x; then\n cd src\nfi\ngit show main:src/a.rs",
        None,
        None,
    ),
    (
        "for d in x; do\n ls\n cd src\ndone; git show main:src/a.rs",
        None,
        None,
    ),
    // It does not here.
    (
        "env -C ../other true; git show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "env --chdir=src cat a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    ("sudo -D src cat a.rs", Some("src/a.rs"), Some("src/a.rs")),
    (
        "if x; then ls; fi; cd src; git show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "git cat-file -p main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "(cd src && ls); cd ~/repo; git show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "cd src || exit 1; git show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "(cd src && git show main:src/a.rs)",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "(ls src); git show main:src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    ("cat ~/repo/src/a.rs", Some("src/a.rs"), Some("src/a.rs")),
    (
        "cat ~/repo//src/../src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    ("cat ~/outside/inner/src/a.rs", None, Some("a.rs")),
    ("cat ~/repo/src/gone.rs", None, None),
    ("cat '~other/repo/src/a.rs'", None, None),
    // A script that starts with `cd ~/folder` names the files read there.
    (
        "cd ~/repo/src; cat a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "cd ~/repo/src && cat ./a.rs a.rs | head",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "cd ~ && cat repo/src/a.rs",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "cd ~/repo/src\n(touch b; cat a.rs)",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "bash -c 'cd ~/repo/src && cat a.rs'",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    (
        "cd ~/repo/src && bash -c 'cat a.rs'",
        Some("src/a.rs"),
        Some("src/a.rs"),
    ),
    ("cd ~/outside/inner/src; cat a.rs", None, Some("a.rs")),
    // Which folder it is read in is not sure.
    ("cd ~/repo/src | cat a.rs", None, None),
    ("cd ~/repo/src & cat a.rs", None, None),
    ("cd ~/repo/src && touch b & cat a.rs", None, None),
    ("cd ~/repo/src || cat a.rs", None, None),
    ("touch b && cd ~/repo/src && cat a.rs", None, None),
    ("(cd ~/repo/src && touch b); cat a.rs", None, None),
    ("cd '~/repo/src' && cat a.rs", None, None),
    ("cd ~other/repo/src; cat a.rs", None, None),
    ("cd ~/repo && cat ../repo/src/a.rs", None, None),
    ("cd ~/repo && env -C \"$X\" cat src/a.rs", None, None),
    // Nor after the next change of folder.
    ("cd ~/repo/src; cd \"$X\"; cat a.rs", None, None),
    ("cd ~/repo/src; cd $(pwd); cat a.rs", None, None),
    ("cd ~/repo/src; cd -; cat a.rs", None, None),
    ("cd ~/repo/src; popd; cat a.rs", None, None),
    ("cd ~/repo/src; cd lib; cat a.rs", None, None),
    ("cd ~/repo/src; (cd lib && touch b); cat a.rs", None, None),
    ("cd ~/repo/src; cd ~/outside; cat a.rs", None, None),
];

#[test]
fn a_file_from_a_root_has_the_name_its_full_path_has() {
    let root = folders();
    for part in [".git/objects", ".git/refs", "src"] {
        fs::create_dir_all(root.join("other").join(part)).unwrap();
    }
    for file in [".git/HEAD", "src/a.rs"] {
        fs::write(root.join("other").join(file), "x").unwrap();
    }
    for (command, window, daily) in COMMANDS {
        let call = ("Bash", json!({"command":command}));
        let lines = [asks(&root, &[call]), answers(1)];
        let (_, rows, agg) = lists(&root, Source::Claude, "s.jsonl", &lines);
        let names: Vec<_> = rows.iter().map(|row| row.0.as_deref()).collect();
        assert_eq!(names, [window], "{command}");
        let names: Vec<_> = agg.all_files.keys().map(|k| k.path.to_string()).collect();
        assert_eq!(names, Vec::from_iter(daily), "{command}");
    }
}
