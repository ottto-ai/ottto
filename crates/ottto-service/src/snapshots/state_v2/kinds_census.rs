//! Census records keep the existing v1 JSON; no hand-written census binary.
use super::*;
use anyhow::ensure;
use std::collections::BTreeMap;
pub(super) fn rows(next: &ScanIndex, rows: &mut mapper::Rows<'_>) -> Result<()> {
    rows.map("file.census", next.claude_request_census.storage_records())?;
    // The previous release requires this row until a later stored-format change drops it.
    rows.put(
        mapper::key("v1_field.census_shadow", "", 0)?,
        &BTreeMap::<String, ()>::new(),
    )
}
pub(super) fn hydrate_txn(
    tx: &mut dyn Transaction,
    index: &mut ScanIndex,
    cx: &mut KindCx,
) -> Result<()> {
    // One typed record per row (the census record decoder), with no entry,
    // byte or hash budget. An undecodable row fails the load, unchanged
    // here and not a goal: none has been observed. Its decode digest seeds
    // the baseline, as for every typed map.
    let rows: BTreeMap<String, super::super::claude_request_census::ClaudeRequestCensusRecord> =
        mapper::read_map(tx, "file.census", None, Some(&mut cx.digests))?;
    for (name, record) in rows {
        ensure!(
            super::super::claude_request_census::admits_entry_key(&name),
            "state_v2_census_record"
        );
        index.claude_request_census.insert(name, record);
    }
    // Authenticate the row without decoding its retired value. The empty
    // object seeds the digest the save computes; any other value seeds a
    // dirty one, so the next graph save replaces it with the empty object.
    if let Some(row) = mapper::root(tx, "v1_field.census_shadow")? {
        let digest = if mapper::bytes(tx, &row)?.as_slice() == b"{}" {
            mapper::digest(&BTreeMap::<String, ()>::new())?
        } else {
            [0; 32]
        };
        cx.digests.insert(row.key, digest);
    }
    Ok(())
}
