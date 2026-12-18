//! Plan human-readable output without receiving private cell values.
//! Text fragments are trusted formatting or escaped field names. Numeric
//! fragments index values that remain in the host process.
use serde::Deserialize;
use serde_json::{json, Value};

pub(super) fn callback_page() -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let logo = strix_viewer::session_asset("/logo.png")
        .filter(|(mime, _)| *mime == "image/png")
        .map(|(_, bytes)| {
            format!(
                r#"<img class="logo" src="data:image/png;base64,{}" alt="" />"#,
                STANDARD.encode(bytes)
            )
        })
        .unwrap_or_default();
    include_str!("callback.html").replace("<!--LOGO-->", &logo)
}

const PREVIEW: usize = 5;
const LIST_PREVIEW: usize = 12;
const DETAIL_WIDTH: usize = 2000;
const SUFFIX: &str = "… [truncated; use --json]";

pub(super) fn label(key: &str) -> String {
    let fixed = match key {
        "secret_prefix" => "prefix",
        "repository_full_name" => "repo",
        "pr_number" => "PR",
        "pr_title" => "title",
        "head_branch" => "head",
        "base_branch" => "base",
        "findings_count" => "findings",
        "open_findings_count" => "open",
        "display_number" => "finding",
        "created_at" => "created",
        "updated_at" => "updated",
        "expires_at" => "expires",
        "last_used_at" => "last used",
        _ => {
            let mut text = String::new();
            let mut prev = false;
            for c in key.chars() {
                if c.is_control() {
                    text.push_str(&format!("\\x{:02x}", c as u32));
                } else {
                    if prev && c.is_ascii_uppercase() {
                        text.push(' ');
                    }
                    text.push(if c == '_' { ' ' } else { c });
                }
                prev = c.is_ascii_lowercase() || c.is_ascii_digit();
            }
            return text.to_lowercase();
        }
    };
    fixed.into()
}

pub(super) fn labels(keys: &[&str]) -> Value {
    let mut result = json!({});
    for key in keys {
        result[*key] = json!(label(key));
    }
    result
}

pub(super) fn limits() -> Value {
    json!({"width":DETAIL_WIDTH,"prefix":DETAIL_WIDTH-SUFFIX.chars().count(),"suffix":SUFFIX})
}

type Fields = Vec<(String, usize, bool)>;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Nested {
    Object { size: usize, fields: Fields },
    List { size: usize },
    Records { size: usize, rows: Vec<Fields> },
}

fn pairs(parts: &mut Vec<Value>, fields: &Fields, separator: &str) {
    for (i, (key, index, _)) in fields.iter().take(PREVIEW).enumerate() {
        if i > 0 {
            parts.push(json!(separator));
        }
        parts.push(json!(format!("{}: ", label(key))));
        parts.push(json!(index));
    }
}

fn record(parts: &mut Vec<Value>, fields: &Fields) {
    let first = |keys: &[&str]| {
        keys.iter().find_map(|key| {
            fields
                .iter()
                .find(|(k, _, present)| *present && k == key)
                .map(|(_, i, _)| *i)
        })
    };
    let severity = first(&["severity"]);
    let status = first(&["status", "state"]);
    parts.push(json!("\n- "));
    if let Some(i) = severity {
        parts.push(json!(i));
    }
    if severity.is_some() && status.is_some() {
        parts.push(json!(" / "));
    }
    if let Some(i) = status {
        parts.push(json!(i));
    }
    if severity.is_some() || status.is_some() {
        parts.push(json!(": "));
    }
    if let Some(i) = first(&["title", "name", "message", "id"]) {
        parts.push(json!(i));
    } else if fields.is_empty() {
        parts.push(json!("record"));
    } else {
        pairs(parts, fields, ", ");
    }
}

impl Nested {
    pub(super) fn plan(self) -> Value {
        let mut parts = Vec::new();
        match self {
            Self::Object { size, fields } => {
                pairs(&mut parts, &fields, "\n");
                let omitted = size.saturating_sub(fields.len().min(PREVIEW));
                if omitted > 0 {
                    if !parts.is_empty() {
                        parts.push(json!("\n"));
                    }
                    parts.push(json!(format!("… {omitted} more field(s)")));
                } else if size == 0 {
                    parts.push(json!("0 nested field(s)"));
                }
            }
            Self::List { size } => {
                if size == 0 {
                    parts.push(json!("none"));
                }
                for i in 0..size.min(LIST_PREVIEW) {
                    if i != 0 {
                        parts.push(json!(", "));
                    }
                    parts.push(json!(i));
                }
                if size > LIST_PREVIEW {
                    parts.push(json!(format!(", … {} more", size - LIST_PREVIEW)));
                }
            }
            Self::Records { size, rows } => {
                parts.push(json!(format!("{size} item(s)")));
                for row in rows.iter().take(PREVIEW) {
                    record(&mut parts, row);
                }
                let more = size.saturating_sub(rows.len().min(PREVIEW));
                if more > 0 {
                    parts.push(json!(format!("\n… {more} more; use --json")));
                }
            }
        }
        Value::Array(parts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn labels_and_detail_bounds() {
        assert_eq!(label("pr_number"), "PR");
        assert_eq!(label("last2Updates_count"), "last2 updates count");
        assert_eq!(label("status\x1b[2J"), "status\\x1b[2 j");
        let limits = limits();
        let at = limits["prefix"].as_u64().unwrap() as usize;
        let suffix = limits["suffix"].as_str().unwrap();
        assert_eq!(at + suffix.chars().count(), 2000);
        assert_eq!(suffix, "… [truncated; use --json]");
    }

    #[test]
    fn nested_record_fallback_and_priority() {
        let rows = vec![
            vec![
                ("title".into(), 0, true),
                ("severity".into(), 1, true),
                ("status".into(), 2, true),
            ],
            vec![("created_at".into(), 3, true)],
            vec![],
        ];
        let plan = Nested::Records { size: 4, rows }.plan();
        assert_eq!(
            plan,
            json!([
                "4 item(s)",
                "\n- ",
                1,
                " / ",
                2,
                ": ",
                0,
                "\n- ",
                "created: ",
                3,
                "\n- ",
                "record",
                "\n… 1 more; use --json"
            ])
        );
    }

    #[test]
    fn nested_previews_have_hard_limits() {
        let fields = (0..10).map(|i| (format!("f{i}"), i, true)).collect();
        let p = Nested::Object { size: 13, fields }.plan();
        assert_eq!(p.as_array().unwrap().last().unwrap(), "… 8 more field(s)");
        let p = Nested::List { size: 100_000 }.plan();
        assert_eq!(p.as_array().unwrap().len(), 24);
        assert_eq!(p[23], ", … 99988 more");
        assert_eq!(Nested::List { size: 0 }.plan(), json!(["none"]));
    }
}
