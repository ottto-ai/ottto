//! SQL text for the store's row, page, part and lookup statements, kept in one
//! place so the plan test below checks the text the store runs.
use super::{predicate, projection, Table};

macro_rules! part_owner {
    () => {
        "owner_table=?1 AND owner_kind=?2 AND owner_key=?3 AND position=?4"
    };
}
pub(super) const DELETE_PARTS: &str = concat!("DELETE FROM value_chunks WHERE ", part_owner!());
pub(super) const PART: &str = concat!(
    "SELECT chunk FROM value_chunks WHERE ",
    part_owner!(),
    " AND chunk_no=?5"
);
pub(super) const PARTS: &str = concat!(
    "SELECT chunk_no,chunk FROM value_chunks WHERE ",
    part_owner!(),
    " ORDER BY chunk_no"
);
pub(super) const SET_REFS: &str = "UPDATE shared_values SET ref_count=?1,row_checksum=?2 WHERE class='request_hash_set' AND id=?3";

pub(super) fn row(columns: &str, table: Table) -> String {
    format!(
        "SELECT {columns} FROM {} WHERE {}",
        table.name(),
        predicate(table)
    )
}
pub(super) fn delete(table: Table) -> String {
    format!("DELETE FROM {} WHERE {}", table.name(), predicate(table))
}
/// One page of a table in key order, from the start or after a whole key.
pub(super) fn page(table: Table, after: bool) -> String {
    let keys = table.keys().join(",");
    let bound = if after { table.keys().len() } else { 0 };
    let filter = if after {
        let placeholders = (1..=bound)
            .map(|n| format!("?{n}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(" WHERE ({keys}) > ({placeholders})")
    } else {
        String::new()
    };
    format!(
        "SELECT {} FROM {}{filter} ORDER BY {keys} LIMIT ?{}",
        projection(table),
        table.name(),
        bound + 1
    )
}
/// One page of a record kind, from the start or after a key and position.
pub(super) fn kind_page(after: bool) -> String {
    let (filter, limit) = if after {
        ("kind=?1 AND (key_bytes,position)>(?2,?3)", 4)
    } else {
        ("kind=?1", 2)
    };
    records(filter, "key_bytes,position", limit)
}
/// One page of a record key's positions, from the start or after a position.
pub(super) fn key_page(after: bool) -> String {
    let (filter, limit) = if after {
        ("kind=?1 AND key_bytes=?2 AND position>?3", 4)
    } else {
        ("kind=?1 AND key_bytes=?2", 3)
    };
    records(filter, "position", limit)
}
fn records(filter: &str, order: &str, limit: usize) -> String {
    format!(
        "SELECT {} FROM records WHERE {filter} ORDER BY {order} LIMIT ?{limit}",
        projection(Table::Records)
    )
}
/// Request sets that share a lookup hash, in id order. Without the named index
/// SQLite walks every set after the given id: the primary key also satisfies
/// `class` and the order, and the store keeps no planner statistics.
pub(super) fn sets_by_hash() -> String {
    format!(
        "SELECT {} FROM shared_values INDEXED BY shared_values_lookup WHERE class='request_hash_set' AND lookup_hash=?1 AND id>?2 ORDER BY id LIMIT ?3",
        projection(Table::RequestSets)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{params_from_iter, types::Null, Connection};

    /// [regress] Each statement reaches its rows through the whole key it is
    /// given and never sorts. A planner change in a SQLite update fails here.
    #[test]
    fn store_statements_search_by_their_whole_key() {
        let conn = Connection::open_in_memory().unwrap();
        super::super::schema(&conn).unwrap();
        let part = "value_chunks USING PRIMARY KEY (owner_table=? AND owner_kind=? AND owner_key=? AND position=?";
        let mut cases = vec![
            (DELETE_PARTS.to_owned(), format!("SEARCH {part})")),
            (PART.to_owned(), format!("SEARCH {part} AND chunk_no=?)")),
            (PARTS.to_owned(), format!("SEARCH {part})")),
            (
                SET_REFS.to_owned(),
                "SEARCH shared_values USING PRIMARY KEY (class=? AND id=?)".into(),
            ),
            (
                kind_page(false),
                "SEARCH records USING PRIMARY KEY (kind=?)".into(),
            ),
            (
                kind_page(true),
                "SEARCH records USING PRIMARY KEY (kind=? AND (key_bytes,position)>(?,?))".into(),
            ),
            (
                key_page(false),
                "SEARCH records USING PRIMARY KEY (kind=? AND key_bytes=?)".into(),
            ),
            (
                key_page(true),
                "SEARCH records USING PRIMARY KEY (kind=? AND key_bytes=? AND position>?)".into(),
            ),
            (
                sets_by_hash(),
                "SEARCH shared_values USING INDEX shared_values_lookup (class=? AND lookup_hash=? AND id>?)"
                    .into(),
            ),
        ];
        for table in Table::ALL {
            let name = table.name();
            let (value, after) = match table {
                Table::Meta => ("value", "name>?"),
                Table::Records => ("inline_value", "(kind,key_bytes,position)>(?,?,?)"),
                Table::RequestSets => ("inline_value", "(class,id)>(?,?)"),
            };
            let key = table
                .keys()
                .iter()
                .map(|key| format!("{key}=?"))
                .collect::<Vec<_>>()
                .join(" AND ");
            let whole = format!("SEARCH {name} USING PRIMARY KEY ({key})");
            cases.push((row(projection(table), table), whole.clone()));
            cases.push((row(value, table), whole.clone()));
            cases.push((delete(table), whole));
            // The first page walks the table in key order and stops at its limit.
            cases.push((page(table, false), format!("SCAN {name}")));
            cases.push((
                page(table, true),
                format!("SEARCH {name} USING PRIMARY KEY ({after})"),
            ));
        }
        for (sql, expected) in cases {
            let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            // Plans do not depend on the values; bind every parameter as NULL.
            let nulls = vec![Null; statement.parameter_count()];
            let plan = statement
                .query_map(params_from_iter(nulls), |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            // One step: no sort, subquery or second table.
            assert_eq!(plan.len(), 1, "{sql}: {plan:?}");
            assert!(plan[0].starts_with(&expected), "{sql}: {plan:?}");
        }
    }
}
