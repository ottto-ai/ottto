//! Independent diagnostic for the cross-build money log. The original receipt
//! and its digest stay intact. A match to the base after removing exactly
//! these leaves rules out any other change to the receipt.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn remove_combined_starts(value: &mut Value) -> usize {
    match value {
        Value::Array(rows) => rows.iter_mut().map(remove_combined_starts).sum(),
        Value::Object(fields) => {
            let mut count = 0;
            if let Some(Value::Object(start)) = fields.get_mut("session_start")
                && start.get("instruction_files")
                    == Some(&json!({
                        "state":"combined","entries":[],"withheld_count":0
                    }))
            {
                start.remove("instruction_files");
                count += 1;
            }
            count
                + fields
                    .values_mut()
                    .map(remove_combined_starts)
                    .sum::<usize>()
        }
        _ => 0,
    }
}

/// Prints the trace digest with the combined start markers removed, when any.
pub(super) fn print(name: &str, receipt: &Value) {
    let mut stripped = receipt.clone();
    let count = remove_combined_starts(&mut stripped);
    if count > 0 {
        let bytes = crate::canonical_json::canonicalize(&stripped).unwrap();
        println!(
            "TRACE_WITHOUT_COMBINED {name} count={count} sha256={:x}",
            Sha256::digest(bytes)
        );
    }
}
