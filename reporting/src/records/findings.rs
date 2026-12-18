//! Normalize saved findings and prepare revisions. Persistence callbacks run
//! in the host before it adopts a proposed revision.
use crate::{render, Result};
use serde_json::{json, Map, Value};
use std::{fs, path::Path};
use time::OffsetDateTime;

const CONTENT: &[&str] = &[
    "title",
    "dependency_metadata",
    "severity",
    "description",
    "impact",
    "target",
    "technical_analysis",
    "poc_description",
    "poc_script_code",
    "remediation_steps",
    "evidence",
    "assumptions",
    "counterevidence",
    "confidence",
    "confidence_rationale",
    "severity_change_conditions",
    "fix_effort",
    "cvss",
    "cvss_breakdown",
    "endpoint",
    "method",
    "cve",
    "cwe",
    "code_locations",
    "http_exchange_ids",
    "fix_verification",
    "fix_pr_body",
];
const DEPENDENCIES: [(&str, &str); 4] = [
    ("confidence", "confidence_rationale"),
    ("severity", "severity_change_conditions"),
    ("cvss", "cvss_breakdown"),
    ("code_locations", "fix_verification"),
];

pub(super) fn present(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    }
}

fn title(s: &str) -> String {
    s.split(|c: char| c.is_whitespace() || c <= ' ' || c == '\x7f')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn normalize(key: &str, raw: &Value) -> Value {
    let Some(s) = raw.as_str() else {
        return raw.clone();
    };
    match key {
        "title" => json!(title(s)),
        "severity" | "confidence" | "fix_effort" | "finding_class" => {
            json!(s.trim().to_lowercase())
        }
        _ => json!(s.trim()),
    }
}

fn author(row: &mut Value, who: &Value) {
    for key in ["agent_id", "agent_name"] {
        if present(&who[key]) {
            row[key] = who[key].clone()
        }
    }
}

fn reason(input: &Value) -> String {
    input["reason"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .chars()
        .take(500)
        .collect()
}

fn create(fields: &Value) -> Result<Value> {
    let id = next(&fields["active_ids"], &fields["history"])?;
    let mut row = json!({"id":id,"timestamp":render::timestamp(OffsetDateTime::now_utc())?});
    for key in CONTENT {
        let v = &fields[*key];
        if present(v) || matches!(*key, "title" | "severity") {
            row[*key] = normalize(key, v);
        }
    }
    row["finding_class"] = if present(&fields["finding_class"]) {
        normalize("finding_class", &fields["finding_class"])
    } else {
        json!("dynamic")
    };
    author(&mut row, fields);
    Ok(row)
}

fn revise(input: &Value) -> Result<Value> {
    let old = &input["report"];
    let mut changed = Map::new();
    for key in CONTENT {
        let value = normalize(key, &input["fields"][*key]);
        if value.is_null() || value == "" || old[*key] == value {
            continue;
        }
        changed.insert(key.to_string(), value);
    }
    if changed.is_empty() {
        return Ok(Value::Null);
    }
    let mut revised = old.clone();
    let mut dropped = Vec::new();
    for (key, dependent) in DEPENDENCIES {
        if changed.contains_key(key) && !changed.contains_key(dependent) && present(&old[dependent])
        {
            revised
                .as_object_mut()
                .ok_or("expected report")?
                .remove(dependent);
            dropped.push(dependent);
        }
    }
    let stamp = render::timestamp(OffsetDateTime::now_utc())?;
    let mut names = changed.keys().collect::<Vec<_>>();
    names.sort_unstable();
    let mut entry = json!({"timestamp":stamp,"fields":names});
    if !dropped.is_empty() {
        dropped.sort_unstable();
        entry["dropped_fields"] = json!(dropped);
    }
    let reason = reason(input);
    if !reason.is_empty() {
        entry["reason"] = json!(reason)
    }
    author(&mut entry, input);
    for key in ["severity", "cvss", "confidence"] {
        if changed.contains_key(key) && !old[key].is_null() {
            entry[format!("previous_{key}")] = old[key].clone();
        }
    }
    let mut history = match revised["update_history"].take() {
        Value::Array(rows) => rows
            .into_iter()
            .filter(Value::is_object)
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    history.push(entry);
    revised["update_history"] = Value::Array(history);
    revised["updated_at"] = json!(stamp);
    revised
        .as_object_mut()
        .ok_or("expected report")?
        .extend(changed);
    Ok(revised)
}

fn withdrawal(input: &Value) -> Result<Value> {
    // Return indexes rather than re-encoding old history. This keeps the
    // original numeric precision and avoids copying previous report text back.
    let keep: Vec<_> = input["history"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(i, row)| row.is_object().then_some(i))
        .collect();
    Ok(json!({"keep":keep,"entry":deletion(input)?}))
}

fn deletion(input: &Value) -> Result<Value> {
    let report = &input["report"];
    if !report["id"].as_str().is_some_and(crate::bundle::valid_id) {
        return Err("invalid withdrawal identifier".into());
    }
    let mut entry = json!({"id":report["id"],"title":report["title"],"severity":report["severity"],
        "filed_at":report["timestamp"],"deleted_at":render::timestamp(OffsetDateTime::now_utc())?,
        "reason":reason(input)});
    if present(&report["agent_id"]) {
        entry["filed_by_agent_id"] = report["agent_id"].clone()
    }
    author(&mut entry, input);
    Ok(entry)
}

// A withdrawn ID still belongs to its original finding. Scan the two
// collections together so record creation needs just one worker request.
fn next(ids: &Value, history: &Value) -> Result<Value> {
    let active = ids.as_array().ok_or("expected active IDs")?.iter();
    let retired = history
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| &row["id"]);
    let mut max = 0u64;
    for id in active.chain(retired).filter_map(Value::as_str) {
        // Publication treats filenames as case-insensitive on every host.
        if let Some(suffix) = id
            .split_once('-')
            .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("vuln"))
            .map(|(_, suffix)| suffix)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            max = max.max(suffix.parse()?);
        }
    }
    Ok(json!(format!(
        "vuln-{:04}",
        max.checked_add(1).ok_or("report ID overflow")?
    )))
}

pub(super) fn load(path: &Path) -> Result<Value> {
    if !path.is_absolute() || path.file_name() != Some("vulnerabilities.json".as_ref()) {
        return Err("unexpected findings path".into());
    }
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Value::Null),
        Err(e) => return Err(e.into()),
        Ok(meta) if !meta.is_file() => return Err("expected regular findings file".into()),
        _ => (),
    }
    let mut rows: Vec<Value> = serde_json::from_slice(&fs::read(path)?)?;
    rows.retain(Value::is_object);
    for row in &mut rows {
        if !present(&row["finding_class"]) {
            row["finding_class"] = json!(if present(&row["dependency_metadata"]) {
                "dependency_cve"
            } else {
                "dynamic"
            });
        }
        if let Some(original) = row["title"].as_str() {
            row["title"] = json!(title(original));
        }
    }
    Ok(Value::Array(rows))
}

pub(super) fn request(op: &str, input: &str) -> Result<String> {
    let value: Value = serde_json::from_str(input)?;
    let response = match op {
        "finding-create" => create(&value)?,
        "finding-revise" => revise(&value)?,
        "finding-deletion" => withdrawal(&value)?,
        _ => return Err("unknown report operation".into()),
    };
    Ok(serde_json::to_string(&response)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn titles_and_legacy_classes_are_normalized_without_stale_markdown() -> Result<()> {
        let root = super::super::tests::Fixture::new();
        let path = root.0.join("vulnerabilities.json");
        assert_eq!(load(&path)?, Value::Null);
        let row = create(
            &json!({"active_ids":[],"title":"\tFirst\r\n   sample\u{0} form ","severity":" High ","cvss":0.0}),
        )?;
        assert_eq!(row["title"], "First sample form");
        assert_eq!(row["severity"], "high");
        assert_eq!(row["cvss"], 0.0);
        assert_eq!(row["finding_class"], "dynamic");
        fs::write(
            &path,
            json!([{"id":"one","title":"A\nB","dependency_metadata":{"package_name":"example"}},
            null,{"id":"two","title":"OK"}])
            .to_string(),
        )?;
        let result = load(&path)?;
        assert_eq!(result[0]["finding_class"], "dependency_cve");
        assert_eq!(result[0]["title"], "A B");
        assert_eq!(result[1]["finding_class"], "dynamic");
        for content in ["{bad", "{}", "null"] {
            fs::write(&path, content)?;
            assert!(load(&path).is_err());
            assert_eq!(fs::read_to_string(&path)?, content);
        }
        Ok(())
    }
    #[test]
    fn revision_preserves_identity_and_removes_superseded_fields() -> Result<()> {
        let report = json!({"id":"vuln-0009","confidence":"low","confidence_rationale":"old",
            "cvss":5.0,"cvss_breakdown":{"old":true},"severity":"medium","severity_change_conditions":"old",
            "agent_id":"author","title":"Review","update_history":[false,{"reason":"earlier"}]});
        let identical = json!({"report":report,"fields":{"severity":"MEDIUM","title":"\tReview","id":"vuln-0001","agent_id":"someone"}});
        assert!(revise(&identical)?.is_null());
        let revised = revise(
            &json!({"report":report,"reason":"界".repeat(501),"agent_id":"editor",
            "fields":{"confidence":" HIGH ","cvss":9.8,"severity":"critical","severity_change_conditions":" new ",
            "agent_id":"untrusted","id":"another","timestamp":"other"}}),
        )?;
        assert_eq!(revised["agent_id"], "author");
        assert_eq!(revised["id"], "vuln-0009");
        assert!(revised.get("confidence_rationale").is_none());
        assert!(revised.get("cvss_breakdown").is_none());
        assert_eq!(revised["severity_change_conditions"], "new");
        assert_eq!(revised["update_history"][0]["reason"], "earlier");
        let entry = &revised["update_history"][1];
        assert_eq!(
            entry["dropped_fields"],
            json!(["confidence_rationale", "cvss_breakdown"])
        );
        assert_eq!(entry["previous_severity"], "medium");
        assert_eq!(entry["previous_confidence"], "low");
        assert_eq!(entry["previous_cvss"], 5.0);
        assert_eq!(entry["reason"], "界".repeat(500));
        assert_eq!(entry["agent_id"], "editor");
        assert_eq!(entry["timestamp"], revised["updated_at"]);
        Ok(())
    }
    #[test]
    fn withdrawals_keep_original_author_and_reserve_identifiers() -> Result<()> {
        let old =
            json!({"id":"vuln-0012","agent_id":"first","timestamp":"earlier","title":"Sample"});
        let patch = withdrawal(
            &json!({"report":old,"reason":"  duplicate  ","agent_id":"second",
            "history":[null,{"id":"old","reason":"private"},4,{}]}),
        )?;
        assert_eq!(patch["keep"], json!([1, 3]));
        assert!(!patch.to_string().contains("private"));
        let row = &patch["entry"];
        assert_eq!(row["filed_by_agent_id"], "first");
        assert_eq!(row["agent_id"], "second");
        assert_eq!(row["filed_at"], "earlier");
        assert_eq!(row["reason"], "duplicate");
        let fields = json!({"active_ids":["vuln-0002",null,"other-999","vuln-31x"],
            "history":[false,{},row],"title":"Another","severity":"low","id":"vuln-0002"});
        let created = create(&fields)?;
        assert_eq!(created["id"], "vuln-0013");
        for key in ["active_ids", "history"] {
            assert!(created.get(key).is_none());
        }
        Ok(())
    }

    #[test]
    fn identifier_allocation_handles_legacy_cases_and_overflow() -> Result<()> {
        for (active, history, expected) in [
            (json!([]), Value::Null, "vuln-0001"),
            (json!(["vuln-0009"]), json!([]), "vuln-0010"),
            (
                json!(["vuln-9999"]),
                json!([{"id":"vuln-0002"}]),
                "vuln-10000",
            ),
            (
                json!(["VULN-0010", "vuln-010"]),
                json!({"id":"bad"}),
                "vuln-0011",
            ),
            (json!([]), json!([{"id":"Vuln-0020"},null]), "vuln-0021"),
        ] {
            assert_eq!(next(&active, &history)?, expected);
        }
        assert!(create(&json!({"id":"untrusted"})).is_err());
        assert!(next(&json!(["vuln-18446744073709551615"]), &Value::Null).is_err());
        assert!(next(&json!([]), &json!([{"id":"vuln-18446744073709551616"}])).is_err());
        Ok(())
    }
}
