use super::private;
use crate::Result;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{fs, io, path::PathBuf};

type Block = Map<String, Value>;

#[derive(Deserialize)]
pub(super) struct Settings {
    path: PathBuf,
    persist: bool,
    fields: Vec<Field>,
    environment: Block,
}

#[derive(Deserialize)]
struct Field {
    section: String,
    name: String,
    aliases: Vec<String>,
    object: bool,
}

impl Field {
    fn first<'a>(&self, source: &'a Block) -> Option<(&str, &'a Value)> {
        self.aliases
            .iter()
            .find_map(|a| source.get(a).map(|v| (a.as_str(), v)))
    }
    fn connection(&self) -> bool {
        self.section == "llm" && matches!(self.name.as_str(), "model" | "api_key" | "api_base")
    }
}

fn stored(bytes: &[u8]) -> Block {
    let Ok(Value::Object(mut doc)) = serde_json::from_slice(bytes) else {
        return Block::new();
    };
    let Some(Value::Object(env)) = doc.remove("env") else {
        return Block::new();
    };
    env.into_iter()
        .map(|(k, v)| (k.to_uppercase(), v))
        .collect()
}

impl Settings {
    fn merge(&self, mut saved: Block) -> Value {
        // A saved credential must never follow a change of provider or endpoint.
        if self.fields.iter().any(|f| {
            f.connection()
                && f.first(&self.environment)
                    .is_some_and(|(_, v)| Some(v) != f.first(&saved).map(|(_, s)| s))
        }) {
            for f in &self.fields {
                if f.connection() || (f.section == "llm" && f.name == "effort_models") {
                    for alias in &f.aliases {
                        saved.remove(alias);
                    }
                }
            }
        }
        let mut nested = json!({});
        for field in &self.fields {
            if let Some((key, value)) = field.first(&self.environment) {
                if self.persist {
                    for alias in &field.aliases {
                        saved.remove(alias);
                    }
                    if value != "" {
                        saved.insert(key.to_owned(), value.clone());
                    }
                }
            } else if !self.persist {
                if let Some((_, v)) = field.first(&saved) {
                    let decoded = if field.object {
                        v.as_str()
                            .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    } else {
                        None
                    };
                    nested[&field.section][&field.name] = decoded.unwrap_or_else(|| v.clone());
                }
            }
        }
        if self.persist {
            json!({"env":saved})
        } else {
            nested
        }
    }

    pub(super) fn resolve(self) -> Result<Value> {
        if !self.path.is_absolute() {
            return Err("absolute config path required".into());
        }
        let saved = match fs::read(&self.path) {
            Ok(data) => stored(&data),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Block::new(),
            Err(e) => return Err(e.into()),
        };
        let result = self.merge(saved);
        if self.persist {
            private::write(&self.path, &serde_json::to_vec_pretty(&result)?)?;
            return Ok(Value::Null);
        }
        Ok(result)
    }
}
