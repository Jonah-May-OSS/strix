//! Compare the identities of supplied report records. No network access.
use crate::Result;
use serde_json::{json, Value};

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default().trim()
}

struct Dependency<'a> {
    cve: String,
    package: String,
    ecosystem: String,
    manifest: &'a str,
}
impl<'a> Dependency<'a> {
    fn read(row: &'a Value) -> Option<Self> {
        let meta = &row["dependency_metadata"];
        let cve = field(row, "cve").to_uppercase();
        let package = field(meta, "package_name").to_lowercase();
        if package.is_empty() || cve.is_empty() {
            return None;
        }
        Some(Self {
            cve,
            package,
            ecosystem: field(meta, "package_ecosystem").to_lowercase(),
            manifest: field(meta, "manifest_path"),
        })
    }
}

fn package_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '@' | '.' | '/' | '-')
}

fn mentions(text: &str, term: &str) -> bool {
    text.match_indices(term).any(|(i, _)| {
        !text[..i].chars().next_back().is_some_and(package_char)
            && !text[i + term.len()..]
                .chars()
                .next()
                .is_some_and(package_char)
    })
}

fn identical(row: &Value, suffix: &str) -> Value {
    json!({"is_duplicate":true,"duplicate_id":row["id"].as_str().unwrap_or_default().chars().take(64).collect::<String>(),
        "confidence":1.0,"reason":format!("Same dependency CVE/package identity{suffix}")})
}

fn compare(candidate: &Value, existing: &[Value]) -> Option<Value> {
    if existing.is_empty() {
        return Some(
            json!({"is_duplicate":false,"duplicate_id":"","confidence":1.0,
            "reason":"No existing reports to compare against"}),
        );
    }
    let key = Dependency::read(candidate)?;
    let mut ambiguous = false;
    for row in existing {
        if let Some(old) = Dependency::read(row) {
            if old.cve != key.cve || old.package != key.package {
                continue;
            }
            if !old.manifest.is_empty() && !key.manifest.is_empty() && old.manifest != key.manifest
            {
                continue;
            }
            if key.ecosystem == old.ecosystem {
                return Some(identical(row, ""));
            }
            if key.ecosystem.is_empty() || old.ecosystem.is_empty() {
                return Some(identical(row, " with missing ecosystem"));
            }
        } else if field(row, "cve").to_uppercase() == key.cve {
            ambiguous = true;
            let text = [
                "title",
                "description",
                "impact",
                "target",
                "technical_analysis",
                "poc_description",
                "evidence",
            ]
            .map(|name| field(row, name))
            .join(" ")
            .to_lowercase();
            if mentions(&text, &key.package)
                && (key.ecosystem.is_empty() || mentions(&text, &key.ecosystem))
            {
                return Some(identical(row, " in legacy report"));
            }
        }
    }
    if ambiguous {
        return None;
    }
    let label = if key.ecosystem.is_empty() {
        key.package
    } else {
        format!("{}/{}", key.ecosystem, key.package)
    };
    Some(
        json!({"is_duplicate":false,"duplicate_id":"","confidence":1.0,
        "reason":format!("No existing dependency report for {} in {label}",key.cve)}),
    )
}

fn projection(row: &Value) -> Value {
    let mut result = json!({});
    for key in [
        "id",
        "title",
        "description",
        "impact",
        "target",
        "technical_analysis",
        "poc_description",
        "endpoint",
        "method",
        "cve",
        "dependency_metadata",
    ] {
        let v = &row[key];
        if !super::findings::present(v) || v == false || v == 0 {
            continue;
        }
        if let Some(text) = v.as_str() {
            if let Some((index, _)) = text.char_indices().nth(8000) {
                result[key] = json!(format!("{}...[truncated]", &text[..index]));
                continue;
            }
        }
        result[key] = v.clone();
    }
    result
}

fn decision(content: &str, ids: &[Value]) -> Result<Value> {
    if content.is_empty() {
        return Ok(
            json!({"is_duplicate":false,"duplicate_id":"","confidence":0.0,"reason":"Empty response from LLM"}),
        );
    }
    let text = content
        .find('{')
        .zip(content.rfind('}'))
        .and_then(|(a, b)| content.get(a..=b))
        .ok_or("No JSON object found in dedupe response")?;
    let data: Value = serde_json::from_str(text)?;
    let duplicate = data["is_duplicate"]
        .as_bool()
        .ok_or("is_duplicate must be a boolean")?;
    let id = data["duplicate_id"].as_str().unwrap_or_default();
    if duplicate {
        if id.is_empty() {
            return Err("A duplicate decision must name an existing report ID".into());
        }
        // Never trim or shorten an untrusted reference before membership testing.
        if !ids.iter().any(|v| v.as_str() == Some(id)) {
            return Err("Duplicate decision refers to an unknown report ID".into());
        }
    }
    let raw = &data["confidence"];
    let confidence = raw
        .as_f64()
        .or_else(|| raw.as_str()?.trim().parse().ok())
        .filter(|n| n.is_finite())
        .unwrap_or_default();
    let reason = data["reason"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(500)
        .collect::<String>();
    Ok(json!({"is_duplicate":duplicate,"duplicate_id":id,"confidence":confidence,"reason":reason}))
}

pub(super) fn request(op: &str, input: &str) -> Result<String> {
    let data: Value = serde_json::from_str(input)?;
    let result = if op == "report-decision" {
        decision(
            data["content"].as_str().ok_or("expected text")?,
            data["ids"].as_array().ok_or("expected IDs")?,
        )?
    } else {
        let existing = data["existing_reports"]
            .as_array()
            .ok_or("expected reports")?;
        let candidate = &data["candidate"];
        match compare(candidate, existing) {
            Some(result) => json!({"decision":result}),
            None => {
                let fields = json!({"candidate":projection(candidate),
                    "existing_reports":existing.iter().map(projection).collect::<Vec<_>>()});
                let message = format!("Compare this candidate vulnerability against existing reports:\n\n{}\n\nRespond with ONLY the JSON object described in the system prompt.", serde_json::to_string_pretty(&fields)?);
                json!({"system":include_str!("comparison.txt").trim_end().replace("\r\n","\n"),
                    "input":message,"ids":existing.iter().map(|row| &row["id"]).collect::<Vec<_>>()})
            }
        }
    };
    Ok(serde_json::to_string(&result)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Value {
        json!({"cve":"CVE-2024-0001","dependency_metadata":{"package_name":"sample","package_ecosystem":"npm","manifest_path":"app/package.json"}})
    }
    #[test]
    fn comparison_prepares_the_prompt_and_binds_the_original_ids() -> Result<()> {
        let candidate = json!({"title":"Example","private":"must stay local"});
        let empty = request(
            "report-compare",
            &json!({"candidate":candidate,"existing_reports":[]}).to_string(),
        )?;
        let direct: Value = serde_json::from_str(&empty)?;
        assert_eq!(direct["decision"]["confidence"], 1.0);
        assert!(direct.get("input").is_none());
        let id = "x".repeat(81);
        let query = json!({"candidate":candidate,"existing_reports":[{"id":id,"title":"Prior"}]});
        let plan: Value = serde_json::from_str(&request("report-compare", &query.to_string())?)?;
        assert_eq!(plan["ids"], json!([id]));
        assert!(plan["system"].as_str().unwrap().contains("duplicate_id"));
        let prompt = plan["input"].as_str().unwrap();
        assert!(prompt.contains("Example") && prompt.contains("Prior"));
        assert!(!prompt.contains("must stay local"));
        assert_eq!(decision("", &[])?["is_duplicate"], false);
        Ok(())
    }

    #[test]
    fn limits_comparison_fields_and_preserves_identity() {
        let mut report = fixture();
        report["description"] = json!("雪".repeat(8001));
        report["unrelated"] = json!("private");
        let clean = projection(&report);
        assert_eq!(clean["cve"], report["cve"]);
        assert_eq!(clean["dependency_metadata"], report["dependency_metadata"]);
        assert_eq!(
            clean["description"],
            format!("{}...[truncated]", "雪".repeat(8000))
        );
        assert!(clean.get("unrelated").is_none());
    }
    #[test]
    fn legacy_records_require_whole_package_and_ecosystem_names() {
        for title in [
            "Unclear",
            "npm sample-package",
            "pypi sample",
            "npm @org/sample",
            "npm sample.js",
            "npm _sample",
        ] {
            let row = json!({"id":"a","cve":"cve-2024-0001","title":title});
            assert_eq!(compare(&fixture(), &[row]), None);
        }
        let row = json!({"id":"a","cve":"cve-2024-0001","title":"NPM (Sample)"});
        assert_eq!(compare(&fixture(), &[row]).unwrap()["duplicate_id"], "a");
    }
    #[test]
    fn missing_ecosystem_keeps_identity_unless_manifest_differs() {
        let mut row = json!({"id":"x","cve":"cve-2024-0001","dependency_metadata":{"package_name":" SAMPLE "}});
        assert_eq!(
            compare(&fixture(), &[row.clone()]).unwrap()["duplicate_id"],
            "x"
        );
        row["dependency_metadata"]["manifest_path"] = json!("other/package.json");
        assert_eq!(compare(&fixture(), &[row]).unwrap()["is_duplicate"], false);
    }
    #[test]
    fn only_boolean_decisions_with_exact_references_are_accepted() -> Result<()> {
        for invalid in [
            json!("false"),
            json!("true"),
            json!(1),
            json!(0),
            Value::Null,
            json!([]),
            json!({}),
        ] {
            assert!(decision(&json!({"is_duplicate":invalid}).to_string(), &[]).is_err());
        }
        let ids = [json!("vuln-0001")];
        for id in ["", "vuln-0001 ", "unknown"] {
            assert!(decision(
                &json!({"is_duplicate":true,"duplicate_id":id}).to_string(),
                &ids
            )
            .is_err());
        }
        let valid = json!({"is_duplicate":true,"duplicate_id":"vuln-0001","confidence":"0.9","reason":"雪".repeat(550)});
        let result = decision(&format!("response\n{valid}\n"), &ids)?;
        assert_eq!(result["confidence"], 0.9);
        assert_eq!(result["reason"], "雪".repeat(500));
        Ok(())
    }
}
