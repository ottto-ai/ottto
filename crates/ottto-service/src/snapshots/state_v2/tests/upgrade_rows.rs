//! Physical member rows for cold-open fixtures.
use super::super::*;
use serde_json::value::RawValue;

/// Add literal members to a published kind in one storage transaction.
/// The mapper gives shared request sets the same encoding and custody as a
/// graph save, even for a kind the current loader no longer hydrates.
#[cfg(test)]
pub(crate) fn seed_published_rows_for_test(index: &ScanIndex, kind: &str, rows: &[(&str, &str)]) {
    runtime::with_session_db(index, |db| {
        let generation = db.read_control::<u64>("generation").unwrap().unwrap();
        let mut tx = db.begin(TxnMode::Write).unwrap();
        let manifest = mapper::key(kind, "", 0).unwrap();
        let count = tx.get(&manifest).unwrap().map_or(0, |header| {
            let bytes = mapper::bytes(&mut tx, &header).unwrap();
            codec::decode::<usize>(&bytes, value_cap(&manifest)).unwrap()
        });
        for &(name, json) in rows {
            let key = mapper::key(kind, name, 1).unwrap();
            assert!(tx.get(&key).unwrap().is_none(), "duplicate fixture member");
            let value: &RawValue = serde_json::from_str(json).unwrap();
            mapper::put(&mut tx, &key, value).unwrap();
        }
        mapper::put(&mut tx, &manifest, &(count + rows.len())).unwrap();
        assert_eq!(
            tx.commit(generation, generation + 1),
            DurableCommitOutcome::Committed(generation + 1)
        );
    });
}
