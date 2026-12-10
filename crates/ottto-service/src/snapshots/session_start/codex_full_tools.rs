//! Render request-one Codex tool namespaces for the exact input-token check.

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use std::fmt::{self, Write as _};

const NAMESPACE_TOKENS: u64 = 5;
const MESSAGE_TOKENS: u64 = 4;
const REQUEST_TOKENS: u64 = 31; // "# Tools" and the opening request framing.
const MAX_SCHEMA_DEPTH: usize = 32;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct OpeningTools {
    messages: u64,
    tokens: Option<u64>,
}
crate::heap_layout_bound::no_heap!(true; OpeningTools { messages, tokens });

impl OpeningTools {
    pub(super) fn note_message(&mut self) {
        self.messages = self.messages.saturating_add(1);
    }

    // The request has one complete additional_tools list. A later list
    // could describe a replacement or a delta; its accounting is unproven.
    pub(super) fn count(&mut self, raw: &str, len: usize) -> Option<Vec<u64>> {
        if self.tokens.is_some() {
            return None;
        }
        let line: ToolLine<'_> = serde_json::from_str(raw).ok()?;
        if line.payload.tools.len() != len {
            return None;
        }
        let mut total = 0u64;
        let mut counts = Vec::with_capacity(len);
        let mut text = String::new();
        for raw in line.payload.tools {
            text.clear();
            let namespace: Namespace<'_> = serde_json::from_str(raw.get()).ok()?;
            namespace.render(&mut text)?;
            let count = crate::start_token_meter::count(&text)?.checked_add(NAMESPACE_TOKENS)?;
            total = total.checked_add(count)?;
            counts.push(count);
        }
        self.tokens = Some(total);
        Some(counts)
    }

    pub(super) fn counted(&self) -> bool {
        self.tokens.is_some()
    }

    /// A logged base-instructions message was counted with the other
    /// messages; metadata supplies that message only on the fallback route.
    pub(super) fn reconciles(
        &self,
        parts: [u64; super::codex_tokens::TOKEN_PARTS],
        metadata_system: bool,
        first_turn: u64,
    ) -> bool {
        let total = self.tokens.and_then(|tools| {
            let messages = self.messages.checked_add(u64::from(metadata_system))?;
            let framing = messages
                .checked_mul(MESSAGE_TOKENS)?
                .checked_add(REQUEST_TOKENS)?;
            parts
                .into_iter()
                .try_fold(tools.checked_add(framing)?, u64::checked_add)
        });
        total == Some(first_turn)
    }
}

#[derive(Deserialize)]
struct ToolLine<'a> {
    #[serde(borrow)]
    payload: ToolList<'a>,
}

#[derive(Deserialize)]
struct ToolList<'a> {
    #[serde(borrow)]
    tools: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum NamespaceKind {
    Namespace,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Namespace<'a> {
    #[serde(rename = "type")]
    _kind: NamespaceKind,
    name: String,
    description: Option<String>,
    #[serde(borrow)]
    tools: Vec<Tool<'a>>,
}

impl Namespace<'_> {
    fn render(&self, out: &mut String) -> Option<()> {
        writeln!(out, "## {}\n", self.name).ok()?;
        if let Some(description) = &self.description {
            for line in description.lines() {
                if self.tools.is_empty() {
                    writeln!(out, "{line}").ok()?;
                } else {
                    writeln!(out, "// {line}").ok()?;
                }
            }
        }
        if self.tools.is_empty() {
            out.pop();
            return Some(());
        }
        writeln!(out, "namespace {} {{\n", self.name).ok()?;
        for tool in &self.tools {
            tool.render(out)?;
        }
        write!(out, "}} // namespace {}", self.name).ok()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ToolKind {
    Function,
    Custom,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tool<'a> {
    #[serde(rename = "type")]
    kind: ToolKind,
    name: String,
    description: String,
    strict: Option<bool>,
    #[serde(borrow)]
    parameters: Option<&'a RawValue>,
    format: Option<FreeformFormat>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum FreeformFormat {
    Text,
    // Validation of the call input lives in this transport field. The
    // calibrated model-facing declaration is FREEFORM for both formats.
    Grammar {
        #[serde(rename = "syntax")]
        _syntax: String,
        #[serde(rename = "definition")]
        _definition: String,
    },
}

impl Tool<'_> {
    fn render(&self, out: &mut String) -> Option<()> {
        let Self {
            kind,
            name,
            description,
            strict,
            parameters,
            format,
        } = self;
        writeln!(out, "// {description}").ok()?;
        match (kind, strict, parameters, format) {
            (ToolKind::Function, _, Some(schema), None) => {
                write!(out, "type {name} = (_: ").ok()?;
                render_type(out, serde_json::from_str(schema.get()).ok()?, "", 0)?;
                writeln!(out, ") => any;\n").ok()
            }
            (ToolKind::Function, _, None, None) => writeln!(out, "type {name} = () => any;\n").ok(),
            (ToolKind::Custom, None, None, Some(_)) => {
                writeln!(out, "type {name} = (FREEFORM) => any;\n").ok()
            }
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SchemaKind {
    Object,
    String,
    Integer,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema<'a> {
    #[serde(rename = "type")]
    kind: SchemaKind,
    #[serde(default, deserialize_with = "present")]
    description: Option<String>,
    #[serde(default, borrow, deserialize_with = "present")]
    properties: Option<Properties<'a>>,
    #[serde(default, deserialize_with = "present")]
    required: Option<Vec<String>>,
    // Codex records this on the calibrated objects. Harmony emits the
    // property declarations without a separate closed-object marker.
    #[serde(rename = "additionalProperties", default, deserialize_with = "present")]
    additional_properties: Option<bool>,
}

// Missing optional keywords carry no information, but an explicit null
// cannot stand in for the supported string, array or object shape.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

// Only property order affects rendering. Keep that map ordered here without
// changing serde_json::Map elsewhere in the transcript fold.
struct Properties<'a>(Vec<(String, &'a RawValue)>);

impl<'de: 'a, 'a> Deserialize<'de> for Properties<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OrderedProperties;
        impl<'de> Visitor<'de> for OrderedProperties {
            type Value = Properties<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an ordered object of tool properties")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut properties = Vec::new();
                let mut names = std::collections::HashSet::new();
                while let Some((key, value)) = map.next_entry::<String, &RawValue>()? {
                    if !names.insert(key.clone()) {
                        return Err(de::Error::custom("duplicate tool property"));
                    }
                    properties.push((key, value));
                }
                Ok(Properties(properties))
            }
        }
        let properties = deserializer.deserialize_map(OrderedProperties)?;
        Ok(properties)
    }
}

fn render_type(out: &mut String, schema: Schema<'_>, indent: &str, depth: usize) -> Option<()> {
    if depth == MAX_SCHEMA_DEPTH {
        return None;
    }
    let Schema {
        kind,
        description,
        properties,
        required,
        additional_properties,
    } = schema;
    let scalar = match kind {
        SchemaKind::String => Some("string"),
        SchemaKind::Integer => Some("number"),
        SchemaKind::Object => None,
    };
    if let Some(scalar) = scalar {
        return (properties.is_none() && required.is_none() && additional_properties.is_none())
            .then(|| out.push_str(scalar));
    }
    if additional_properties == Some(true) {
        return None;
    }
    let properties = properties.map_or_else(Vec::new, |properties| properties.0);
    let required = required.unwrap_or_default();
    if required
        .iter()
        .any(|name| !properties.iter().any(|(key, _)| key == name))
    {
        return None;
    }
    if let Some(description) = description {
        writeln!(out, "{indent}// {description}").ok()?;
    }
    writeln!(out, "{{").ok()?;
    let nested = format!("{indent}    ");
    for (key, raw) in properties {
        let property: Schema<'_> = serde_json::from_str(raw.get()).ok()?;
        if let Some(description) = &property.description {
            writeln!(out, "{indent}// {description}").ok()?;
        }
        write!(
            out,
            "{indent}{key}{}: ",
            if required.contains(&key) { "" } else { "?" }
        )
        .ok()?;
        render_type(out, property, &nested, depth + 1)?;
        writeln!(out, ",").ok()?;
    }
    write!(out, "{indent}}}").ok()
}

#[cfg(test)]
mod tests;
