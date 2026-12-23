//! Codex MCP result decoding shared by the reader.

use super::image_size::{ImageRule, Images};
use super::measure::{extract_blocks_text_and_images, python_json_dumps};
use serde_json::Value;

/// Extract the content an MCP call injected into context (result only, NOT the
/// model's invocation arguments).
pub(super) fn codex_mcp_result_text_and_images(
    result: Option<&Value>,
    rule: ImageRule,
) -> (String, Images) {
    let Some(result) = result else {
        return (String::new(), Images::default());
    };
    let Some(obj) = result.as_object() else {
        return (String::new(), Images::default());
    };
    let inner = match obj.get("Ok") {
        Some(Value::Object(_)) => obj.get("Ok").unwrap(),
        _ => result,
    };
    let content = inner.as_object().and_then(|m| m.get("content"));
    match content {
        None => (python_json_dumps(result), Images::default()),
        Some(c) => extract_blocks_text_and_images(Some(c), rule),
    }
}
