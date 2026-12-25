//! The memory and task inventory and the account's start.

use super::*;

/// While it is not known which days are this account's, nothing is uploaded
/// and the ceiling is not used, with the task list on too: the next pass that
/// knows goes at once.
#[test]
fn the_inventory_waits_for_the_account_start() {
    let tree = Tree::new("start-not-known");
    populated(&tree);
    let specs = [spec("default", RootKind::Default, &tree.default_root())];
    let now = SystemTime::now();
    for start_known in [false, true] {
        let hooks = Hooks {
            start_known,
            ..Hooks::default()
        };
        let response = start_known.then_some(ACCEPTED);
        let tasks = (!start_known).then_some(super::super::scheduled_tasks::SCHEMA);
        let on = hint_extra(
            true,
            true,
            json!({ "scheduled_task_inventory_contract": tasks }),
        );
        let (outcome, request) = pass_hooked(&tree, &on, &specs, hooks, now, response, &|| true);
        let expected = if start_known {
            "uploaded"
        } else {
            "start_not_known"
        };
        assert_eq!(outcome.status, expected);
        assert_eq!(request.is_some(), start_known);
        assert_eq!(record_path(&tree.support).exists(), start_known);
    }
}
