//! Folders with a name of the owner of this Mac.
use super::*;

/// [safety] A settings folder with a name of the owner in its path is read like
/// any other and listed without the path.
#[test]
fn a_folder_with_a_name_of_the_owner_is_listed_without_its_path() {
    let owner = crate::upload_policy::owner_names::account().unwrap();
    let inventory = |folder: &str| {
        let tree = Tree::new("owner-folder");
        let root = tree.home.join(folder).join("settings");
        note(&tree.store(&root, "-x-repo"), "a.md", "name: a");
        body_of(&tree, &[spec("default", RootKind::Default, &root)], true)
    };
    let mut plain = inventory("agents");
    let path = plain.config_roots[0].path.take();
    assert_eq!(path.as_deref(), Some("~/agents/settings"));
    assert_eq!(plain.stores[0].note_count, 1);
    let own = inventory(owner);
    assert_eq!(own.config_roots[0].path, None);
    assert!(!own.config_roots[0].outside_home);
    assert_eq!(own.stores[0].notes[0].file, "a.md");
    assert_eq!(own.stores[0].notes, plain.stores[0].notes);
    assert_eq!(own.coverage.skipped, vec![]);
}
