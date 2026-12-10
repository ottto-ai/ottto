//! The model-facing type declarations of Codex's logged parameter schemas.

use super::RenderPolicy;
use serde::de::{self, DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{value::RawValue, Value};
use std::collections::HashSet;
use std::fmt::{self, Write as _};

const MAX_SCHEMA_DEPTH: usize = 32;

// Borrow raw members in their logged order. Deserializing a schema as a
// serde_json::Map sorts its properties before the renderer can see them.
struct Fields<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for Fields<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Ordered;
        impl<'de> Visitor<'de> for Ordered {
            type Value = Fields<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an ordered schema object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut fields = Vec::new();
                let mut names = HashSet::new();
                while let Some((key, value)) = map.next_entry::<String, &RawValue>()? {
                    if !names.insert(key.clone()) {
                        return Err(de::Error::custom("duplicate schema member"));
                    }
                    fields.push((key, value));
                }
                Ok(Fields(fields))
            }
        }
        deserializer.deserialize_map(Ordered)
    }
}

impl<'a> Fields<'a> {
    fn get(&self, key: &str) -> Option<&'a RawValue> {
        self.0
            .iter()
            .find_map(|(name, raw)| (name == key).then_some(*raw))
    }

    fn read<T: DeserializeOwned>(&self, key: &str) -> Option<Option<T>> {
        match self.get(key) {
            Some(raw) => serde_json::from_str(raw.get()).ok().map(Some),
            None => Some(None),
        }
    }

    fn known_keys(&self, shape: &[&str], root: bool) -> bool {
        self.0.iter().all(|(key, _)| {
            shape.contains(&key.as_str())
                || root && key == "$defs"
                || matches!(
                    key.as_str(),
                    "type"
                        | "description"
                        | "default"
                        | "nullable"
                        | "format"
                        | "pattern"
                        | "minimum"
                        | "maximum"
                        | "minLength"
                        | "maxLength"
                        | "maxItems"
                        | "title"
                        | "examples"
                )
        })
    }
}

pub(super) fn render(out: &mut String, raw: &RawValue, policy: RenderPolicy) -> Option<()> {
    let root: Fields<'_> = serde_json::from_str(raw.get()).ok()?;
    let definitions = root
        .get("$defs")
        .map(|defs| serde_json::from_str::<Fields<'_>>(defs.get()))
        .transpose()
        .ok()?;
    let mut renderer = Renderer {
        policy,
        definitions,
        references: HashSet::new(),
    };
    renderer.render_type(out, &root, 0)?;
    // Unused definitions were not part of the calibrated reference shape.
    if !policy.allows_unproven()
        && renderer
            .definitions
            .as_ref()
            .is_some_and(|defs| defs.0.len() != renderer.references.len())
    {
        return None;
    }
    Some(())
}

struct Renderer<'a> {
    policy: RenderPolicy,
    definitions: Option<Fields<'a>>,
    references: HashSet<String>,
}

impl<'a> Renderer<'a> {
    /// Produce a text candidate independently of the provider count. Only a
    /// sole MCP namespace can try an unvalidated shape, and the caller still
    /// has to reconcile the complete request exactly.
    fn fallback(&self, out: &mut String) -> Option<()> {
        self.policy.allows_unproven().then(|| out.push_str("any"))
    }

    fn check(&self, condition: bool) -> Option<()> {
        (condition || self.policy.allows_unproven()).then_some(())
    }

    fn inline_reference(&mut self, fields: &Fields<'_>) -> Option<Fields<'a>> {
        self.check(fields.0.len() == 1)?;
        let reference = fields.read::<String>("$ref")??;
        let name = reference.strip_prefix("#/$defs/")?;
        if name.is_empty() || name.contains(['/', '~']) || !self.references.insert(name.to_owned())
        {
            return None;
        }
        let raw = self.definitions.as_ref()?.get(name)?;
        let target: Fields<'_> = serde_json::from_str(raw.get()).ok()?;
        // A reference to another reference is outside the single inline form.
        target.get("$ref").is_none().then_some(target)
    }

    fn render_type(&mut self, out: &mut String, fields: &Fields<'_>, depth: usize) -> Option<()> {
        if depth >= MAX_SCHEMA_DEPTH {
            return None;
        }
        if fields.get("$ref").is_some() {
            return match self.inline_reference(fields) {
                Some(inlined) => self.render_type(out, &inlined, depth),
                None => self.fallback(out),
            };
        }

        if let Some(description) = fields.read::<String>("description")? {
            self.policy.description(&description)?;
        }
        match fields
            .read::<Value>("type")?
            .as_ref()
            .and_then(Value::as_str)
        {
            Some("object") => self.render_object(out, fields, depth),
            Some("array") => {
                self.check(fields.known_keys(&["items", "minItems"], depth == 0))?;
                let Some(items) = fields.get("items") else {
                    self.fallback(out)?;
                    out.push_str("[]");
                    return Some(());
                };
                let items: Fields<'_> = serde_json::from_str(items.get()).ok()?;
                self.check(
                    matches!(
                        items
                            .read::<Value>("type")?
                            .as_ref()
                            .and_then(Value::as_str),
                        Some("string" | "integer" | "number" | "boolean")
                    ) && items.get("enum").is_none()
                        && items.get("description").is_none(),
                )?;
                // The calibrated minItems annotation is for an object property.
                self.check(depth > 0 || fields.get("minItems").is_none())?;
                self.render_type(out, &items, depth + 1)?;
                out.push_str("[]");
                Some(())
            }
            Some(kind @ ("string" | "integer" | "number" | "boolean")) => {
                self.check(fields.known_keys(&["enum"], depth == 0))?;
                if let Some(values) = fields.read::<Vec<Value>>("enum")? {
                    self.check(
                        !values.is_empty()
                            && values.iter().all(|value| match kind {
                                "string" => value.is_string(),
                                "integer" => value.is_i64() || value.is_u64(),
                                _ => false,
                            }),
                    )?;
                    if !values.is_empty() {
                        for (index, value) in values.iter().enumerate() {
                            if index > 0 {
                                out.push_str(" | ");
                            }
                            write!(out, "{value}").ok()?;
                        }
                        return Some(());
                    }
                }
                out.push_str(if kind == "integer" { "number" } else { kind });
                Some(())
            }
            _ => self.fallback(out),
        }
    }

    fn render_object(&mut self, out: &mut String, fields: &Fields<'_>, depth: usize) -> Option<()> {
        self.check(fields.known_keys(
            &["properties", "required", "additionalProperties"],
            depth == 0,
        ))?;
        self.check(fields.read::<bool>("additionalProperties")? != Some(true))?;
        let properties: Option<Fields<'_>> = fields
            .get("properties")
            .map(|raw| serde_json::from_str(raw.get()))
            .transpose()
            .ok()?;
        let required = fields.read::<Vec<String>>("required")?.unwrap_or_default();
        self.check(
            required
                .iter()
                .all(|key| properties.as_ref().and_then(|p| p.get(key)).is_some()),
        )?;
        if depth == 0 {
            self.render_description(out, fields)?;
        }
        writeln!(out, "{{").ok()?;
        if let Some(properties) = properties {
            for (key, raw) in properties.0 {
                self.render_property(out, &key, raw, required.contains(&key), depth + 1)?;
            }
        }
        out.push('}');
        Some(())
    }

    fn render_property(
        &mut self,
        out: &mut String,
        key: &str,
        raw: &RawValue,
        required: bool,
        depth: usize,
    ) -> Option<()> {
        let original: Fields<'_> = serde_json::from_str(raw.get()).ok()?;
        let is_reference = original.get("$ref").is_some();
        let inlined = if is_reference {
            self.inline_reference(&original)
        } else {
            None
        };
        let property = inlined.as_ref().unwrap_or(&original);
        let description = if original.get("description").is_some() {
            &original
        } else {
            property
        };
        self.render_description(out, description)?;
        let optional = if required { "" } else { "?" };
        write!(out, "{key}{optional}: ").ok()?;
        if is_reference && inlined.is_none() {
            self.fallback(out)?;
            return writeln!(out, ",").ok();
        }
        self.render_type(out, property, depth)?;
        out.push(',');
        if property
            .read::<Value>("type")?
            .as_ref()
            .and_then(Value::as_str)
            == Some("array")
        {
            if let Some(min_items) = property.read::<u64>("minItems")? {
                write!(out, " // minItems: {min_items}").ok()?;
            }
        }
        out.push('\n');
        Some(())
    }

    fn render_description(&self, out: &mut String, fields: &Fields<'_>) -> Option<()> {
        if let Some(description) = fields.read::<String>("description")? {
            self.policy.description(&description)?;
            writeln!(out, "// {description}").ok()?;
        }
        Some(())
    }
}
