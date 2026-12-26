//! Names and paths that hold the shape of a key.
use super::*;

/// [privacy] A note whose texts hold the shape of a key goes up once without
/// them and is then quiet, also when it was accepted with them before.
#[test]
fn a_note_with_a_key_shape_is_sent_once_without_it() {
    let tree = Tree::new("name-shape");
    let memory = populated(&tree);
    // Made here, so that the repository holds no such text.
    let shaped = format!("pass{}=horse7x", "wd");
    note(
        &memory,
        "shape.md",
        &format!("name: {shaped}\ndescription: Set {shaped}"),
    );
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let on = hint(true, true);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let once = |now, accept| pass_once(&tree, &on, &specs, BTreeMap::new(), now, accept);

    let (outcome, request) = crate::key_shapes::without_the_rule(|| once(t0, true));
    assert_eq!(outcome.status, "uploaded");
    assert!(request.unwrap().to_string().contains(&shaped));
    let (outcome, request) = once(t0 + 7 * HOUR, true);
    assert_eq!(outcome.status, "uploaded");
    let request = request.unwrap();
    assert!(!request.to_string().contains(&shaped));
    assert_eq!(request["stores"][0]["note_count"], 6);
    assert_eq!(once(t0 + 14 * HOUR, false).0.status, "unchanged");
}
