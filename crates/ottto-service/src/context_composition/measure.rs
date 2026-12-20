//! Shared text and token measurement.

use super::image_size::{ImageRule, Images};
use super::CHARS_PER_TOKEN;
use serde_json::Value;
use std::path::Path;
use time::Date;

// -------------------------------------------------------------------------
// Primitive measurement helpers (ported 1:1 from the reference).
// -------------------------------------------------------------------------

/// `ceil(chars / 4)`. Uses Unicode scalar count (Python `len`), not bytes.
pub(crate) fn estimate_text_tokens(text: &str) -> u64 {
    let chars = text.chars().count();
    if chars == 0 {
        return 0;
    }
    chars.div_ceil(CHARS_PER_TOKEN) as u64
}

/// Python-compatible `json.dumps(x, ensure_ascii=False)` LENGTH. Only the
/// character length matters (it feeds `estimate_text_tokens`), and length is
/// independent of object key order, so a sorted-key serialization with Python's
/// default `", "` / `": "` separators produces the same length Python would.
pub(super) fn python_json_dumps(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::String(_) => serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(python_json_dumps).collect();
            format!("[{}]", inner.join(", "))
        }
        Value::Object(map) => {
            let inner: Vec<String> = map
                .iter()
                .map(|(k, v)| {
                    let key = serde_json::to_string(&Value::String(k.clone()))
                        .unwrap_or_else(|_| "\"\"".to_string());
                    format!("{}: {}", key, python_json_dumps(v))
                })
                .collect();
            format!("{{{}}}", inner.join(", "))
        }
    }
}

/// Best-effort reconstruction of the text a Claude Code attachment injects.
pub(super) fn serialize_attachment(att: &Value) -> String {
    let Some(obj) = att.as_object() else {
        return python_json_dumps(att);
    };
    let mut parts: Vec<String> = Vec::new();
    for key in [
        "content",
        "snippet",
        "banner",
        "prompt",
        "command",
        "blockingError",
    ] {
        if let Some(Value::String(s)) = obj.get(key) {
            if !s.is_empty() {
                parts.push(s.clone());
            }
        }
    }
    for key in ["addedLines", "addedBlocks", "removedLines"] {
        if let Some(Value::Array(items)) = obj.get(key) {
            if !items.is_empty() {
                for item in items {
                    match item {
                        Value::String(s) => parts.push(s.clone()),
                        other => parts.push(python_json_dumps(other)),
                    }
                }
            }
        }
    }
    if !parts.is_empty() {
        parts.join("\n")
    } else {
        python_json_dumps(att)
    }
}

pub(super) fn image_tokens(block: &Value, rule: ImageRule) -> u64 {
    let source = &block["source"];
    let url = &block["image_url"];
    let data = if source["type"] == "base64" {
        source["data"].as_str()
    } else {
        block["data"].as_str()
    };
    rule.tokens(
        data,
        url.as_str().or_else(|| url["url"].as_str()),
        block.get("detail").map(|v| v.as_str().unwrap_or("")),
    )
}

/// Return joined text and image totals for a tool_result / message content value.
pub(super) fn extract_blocks_text_and_images(
    content: Option<&Value>,
    rule: ImageRule,
) -> (String, Images) {
    let content = match content {
        None | Some(Value::Null) => return (String::new(), Images::default()),
        Some(Value::String(s)) => return (s.clone(), Images::default()),
        Some(other) => other,
    };
    // Borrow blocks: image bodies are counted, so copying them serves no purpose.
    let blocks: &[Value] = match content {
        Value::Array(items) => items.as_slice(),
        Value::Object(_) => std::slice::from_ref(content),
        other => return (python_json_dumps(other), Images::default()),
    };
    let mut texts: Vec<String> = Vec::new();
    let mut images = Images::default();
    for block in blocks {
        let Some(obj) = block.as_object() else {
            // Non-dict element: str(block). For a JSON string that is the raw
            // string; otherwise the compact python repr length is dominated by
            // the same characters, so a json-length proxy is used.
            match block {
                Value::String(s) => texts.push(s.clone()),
                other => texts.push(python_json_dumps(other)),
            }
            continue;
        };
        let bt = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if matches!(bt, "image" | "input_image" | "output_image") {
            images.add(image_tokens(block, rule));
            continue;
        }
        if matches!(bt, "text" | "input_text" | "output_text") {
            if let Some(Value::String(t)) = obj.get("text") {
                texts.push(t.clone());
            }
            continue;
        }
        // tool_reference / unknown structured sub-block -> serialize as text.
        texts.push(python_json_dumps(block));
    }
    (texts.join("\n"), images)
}

// -------------------------------------------------------------------------
// Dates and file names.
// -------------------------------------------------------------------------

pub(super) fn date_ymd(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

pub(super) fn is_truthy_json(value: &Value) -> bool {
    match value {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|v| v != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Null => false,
    }
}

pub(super) fn basename_stem(path: &Path) -> String {
    path.file_stem()
        .and_then(|n| n.to_str())
        .unwrap_or("session")
        .to_string()
}
