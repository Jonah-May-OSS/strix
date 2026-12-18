//! Only public connection metadata may enter a saved report or viewer reply.
//! Treat legacy records as untrusted, including unknown fields inside a row.
use serde_json::{json, Value};

fn label(raw: &Value) -> Option<&str> {
    raw.as_str().map(str::trim).filter(|s| !s.is_empty())
}

pub fn names(raw: &Value) -> Value {
    Value::Array(
        raw.as_array()
            .into_iter()
            .flatten()
            .filter_map(label)
            .map(Value::from)
            .collect(),
    )
}

pub fn status(raw: &Value) -> Value {
    let rows = raw.as_array().into_iter().flatten().filter_map(|row| {
        let mut item = json!({"name":label(&row["name"])?,
            "tool_count":row["tool_count"].as_u64().unwrap_or_default(),
            "dead":row["dead"] == true});
        if let Some(provider) = row.get("provider") {
            item["provider"] = json!(label(provider));
        }
        Some(item)
    });
    Value::Array(rows.collect())
}

pub fn sanitize(record: &mut Value) {
    if let Some(raw) = record.get_mut("mcp_connections") {
        *raw = names(raw);
    }
    if let Some(raw) = record.get_mut("mcp_connection_status") {
        *raw = status(raw);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_display_fields_survive_malformed_and_legacy_records() {
        let mut run = json!({"mcp_connections":[" local ", "", {"token":"secret"}],
            "mcp_connection_status":[null, {"name":"  "},
                {"name":" local ","provider":" vendor ","tool_count":3,"dead":true,
                    "url":"private","auth":{"token":"secret"}},
                {"name":"test","provider":{"secret":true},"tool_count":-5,"dead":"false"},
                {"name":"legacy","tool_count":7,"dead":false}
            ],"status":"completed"});
        sanitize(&mut run);
        let expected = json!({"mcp_connections":["local"],"mcp_connection_status":[
            {"name":"local","provider":"vendor","tool_count":3,"dead":true},
            {"name":"test","provider":null,"tool_count":0,"dead":false},
            {"name":"legacy","tool_count":7,"dead":false}],"status":"completed"});
        assert_eq!(run, expected);
        sanitize(&mut run);
        assert_eq!(run, expected);
        assert_eq!(names(&json!({"token":"secret"})), json!([]));
        assert_eq!(status(&json!("secret")), json!([]));
    }
}
