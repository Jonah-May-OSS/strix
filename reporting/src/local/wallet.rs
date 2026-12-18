//! Parse captured wallet output offline. Only a response observed by the
//! trusted bridge may supply a receipt. Client output is diagnostic only.
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Query {
    Status { text: String },
    Connected { text: String },
    Receipt { responses: Vec<(u16, String)> },
    Diagnostic { text: String },
}

fn spend_status(text: &str) -> Value {
    let mut pending = Value::Null;
    let mut status = Value::Null;
    let mut rest = text;
    while let Some(start) = rest.find(['[', '{']) {
        rest = &rest[start..];
        let mut stream = serde_json::Deserializer::from_str(rest).into_iter::<Value>();
        let Some(Ok(doc)) = stream.next() else {
            rest = &rest[1..];
            continue;
        };
        rest = &rest[stream.byte_offset()..];
        let rows = doc
            .as_array()
            .map_or(std::slice::from_ref(&doc), Vec::as_slice);
        for item in rows {
            let row = if item["data"].is_object() {
                &item["data"]
            } else {
                item
            };
            if let Some(state) = row["status"].as_str() {
                status = json!(state);
                if pending.is_null() && state == "pending_approval" {
                    if let (Some(id), Some(url)) = (
                        row["id"].as_str().filter(|id| !id.is_empty()),
                        row["approval_url"].as_str(),
                    ) {
                        pending = json!([id, url]);
                    }
                }
            }
        }
    }
    json!({"pending":pending,"status":status})
}

fn valid(doc: &Value) -> bool {
    doc["credits_granted"].is_u64()
        && doc["balance"].is_u64()
        && doc["duplicate"].is_boolean()
        && doc["reference"].as_str().is_some_and(|s| !s.is_empty())
}

fn diagnostic(text: &str) -> String {
    // Mask credentials before escaping controls so a tab after "Bearer"
    // cannot hide the separator. Bound output by characters, including ellipsis.
    use std::fmt::Write;
    const LIMIT: usize = 2000;
    let mut result = String::new();
    let mut rest = text;
    let mut mask_next = false;
    while !rest.is_empty() && result.len() < 4 * LIMIT {
        if mask_next && !rest.starts_with(char::is_whitespace) {
            mask_next = false;
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                .unwrap_or(rest.len());
            if end > 0 {
                result.push_str("[redacted]");
                rest = &rest[end..];
                continue;
            }
        }
        let c = rest.chars().next().unwrap();
        if c.is_whitespace()
            && ["bearer", "payment"].iter().any(|word| {
                result
                    .get(result.len().saturating_sub(word.len())..)
                    .is_some_and(|s| s.eq_ignore_ascii_case(word))
            })
        {
            mask_next = true;
        }
        if c.is_control() {
            write!(result, "\\x{:02x}", c as u32).unwrap();
        } else {
            result.push(c);
        }
        rest = &rest[c.len_utf8()..];
    }
    if let Some((pos, _)) = result
        .char_indices()
        .nth(LIMIT - 1)
        .filter(|(pos, c)| pos + c.len_utf8() < result.len() || !rest.is_empty())
    {
        result.truncate(pos);
        result.push('…');
    }
    result
}

impl Query {
    pub(super) fn resolve(self) -> Value {
        match self {
            Self::Status { text } => spend_status(&text),
            Self::Connected { text } => {
                let doc = serde_json::from_str::<Value>(&text).unwrap_or_default();
                let row = doc.get(0).unwrap_or(&doc);
                json!(row["authenticated"] == true)
            }
            Self::Receipt { responses } => responses
                .into_iter()
                .rev()
                .filter(|(code, _)| (200..300).contains(code))
                .filter_map(|(_, body)| serde_json::from_str::<Value>(&body).ok())
                .find(valid)
                .unwrap_or_default(),
            Self::Diagnostic { text } => {
                let parsed = serde_json::from_str::<Value>(&text);
                json!({"detail":diagnostic(&text),"json":parsed.is_ok(),"valid":parsed.as_ref().is_ok_and(valid)})
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pending_handles_banners_arrays_and_invalid_output() {
        let record = json!({"id":"lsrq_9","status":"pending_approval","approval_url":"https://app.link.com/activity/approve/lsrq_9"});
        for text in [
            record.to_string(),
            format!("Update available [CLI]\n[\n{record}\n]\nDone"),
        ] {
            assert_eq!(
                spend_status(&text)["pending"],
                json!([record["id"], record["approval_url"]])
            );
        }
        for text in [r#"[{"id":"lsrq_1","status":"approved"}]"#, "not json", ""] {
            assert!(spend_status(text)["pending"].is_null());
        }
    }
    #[test]
    fn last_status_ignores_done_trailers() {
        let text="{\"status\":\"pending_approval\"}\n{\"type\":\"chunk\",\"data\":{\"status\":\"approved\"}}\n{\"type\":\"done\"}";
        assert_eq!(spend_status(text)["status"], "approved");
        assert_eq!(
            spend_status(&format!("{text}\n{{\"status\":\"expired\"}}"))["status"],
            "expired"
        );
        assert!(spend_status("")["status"].is_null());
    }
    #[test]
    fn only_trusted_successful_receipts_count() {
        let receipt = json!({"credits_granted":1,"balance":3,"duplicate":false,"reference":"ok"});
        let invalid =
            json!({"credits_granted":true,"balance":3,"duplicate":false,"reference":"bad"});
        assert!(!valid(&invalid));
        assert_eq!(
            Query::Receipt {
                responses: vec![
                    (201, receipt.to_string()),
                    (200, invalid.to_string()),
                    (400, receipt.to_string())
                ]
            }
            .resolve(),
            receipt
        );
        assert_eq!(
            Query::Receipt {
                responses: vec![(400, receipt.to_string())]
            }
            .resolve(),
            Value::Null
        );
    }
    #[test]
    fn diagnostics_are_redacted_and_bounded() {
        assert_eq!(
            diagnostic("Bearer abc and pAYmENT\txyz"),
            "Bearer [redacted] and pAYmENT\\x09[redacted]"
        );
        assert_eq!(diagnostic("🎈\u{1b}"), "🎈\\x1b");
        assert_eq!(
            diagnostic(&"é".repeat(2001)),
            format!("{}…", "é".repeat(1999))
        );
    }
}
