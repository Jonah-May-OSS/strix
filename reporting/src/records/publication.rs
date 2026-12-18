//! Publish one report snapshot. Required outputs fail the save. Coverage and
//! SARIF remain independent so a secondary format cannot suppress run.json.
use super::{is_object, path, replace};
use crate::{coverage, publish, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;

// Do not materialize request logs or other large fields while extracting
// coverage metadata. Write the original record with its number spelling intact.
#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Scope {
    run_id: Value,
    run_name: Value,
    status: Value,
    targets_info: Value,
    scan_mode: Value,
    scope_mode: Value,
    diff_scope: Value,
    instruction: Value,
}

pub(super) fn save(input: &str) -> Result<String> {
    let mut parts = input.splitn(6, '\t');
    let file = path(parts.next().ok_or("missing path")?)?;
    let root = file.parent().ok_or("missing directory")?;
    let record = parts.next().ok_or("missing run")?;
    let options: Value = serde_json::from_str(parts.next().ok_or("missing options")?)?;
    let saved = parts.next().ok_or("missing saved IDs")?;
    let reports = parts.next().ok_or("missing reports")?;
    let snapshot = parts.next().ok_or("missing coverage")?;
    if !is_object(record)? {
        return Err("expected run record".into());
    }
    let mut warnings = Vec::new();
    let mut published = json!([]);
    if let Some(text) = options["executive"].as_str().filter(|s| !s.is_empty()) {
        publish::run(
            "executive",
            &root.join("penetration_test_report.md"),
            text.as_bytes(),
            std::io::sink(),
        )?;
    }
    // Empty findings after a deletion must clear the old CSV and JSON too.
    if reports.trim() != "[]" || options["deleted"] == true {
        let input = saved.as_bytes().chain(&b"\n"[..]).chain(reports.as_bytes());
        let mut bytes = Vec::new();
        publish::run("findings", root, input, &mut bytes)?;
        published = serde_json::from_slice(&bytes)?;
    }
    let mut document = Value::Null;
    if snapshot != "null" {
        let result = (|| -> Result<()> {
            let mut payload: Value = serde_json::from_str(snapshot)?;
            if !payload.is_object() {
                return Err("invalid coverage".into());
            }
            payload["run"] = serde_json::to_value(serde_json::from_str::<Scope>(record)?)?;
            document = coverage::document(&payload)?;
            publish::run(
                "coverage",
                &root.join("coverage.json"),
                serde_json::to_vec(&document)?.as_slice(),
                std::io::sink(),
            )
        })();
        if result.is_err() {
            warnings.push("coverage.json")
        }
    }
    // Share the original findings slice with both consumers and always emit a
    // fresh SARIF document, even if it contains no findings.
    let envelope = serde_json::to_vec(&json!({"tool_version":options["tool_version"],
        "repository_context":options["repository_context"],"coverage":document}))?;
    let sarif = envelope[..envelope.len() - 1]
        .chain(&b",\"reports\":"[..])
        .chain(reports.as_bytes())
        .chain(&b"}"[..]);
    if publish::run(
        "sarif",
        &root.join("findings.sarif"),
        sarif,
        std::io::sink(),
    )
    .is_err()
    {
        warnings.push("findings.sarif")
    }
    replace(&file, record)?;
    Ok(json!({"published":published,"warnings":warnings}).to_string())
}
