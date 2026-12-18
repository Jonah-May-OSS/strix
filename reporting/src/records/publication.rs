//! Publish one report snapshot. Required outputs fail the save. Coverage and
//! SARIF remain independent so a secondary format cannot suppress run.json.
use super::{path, provenance, public_record, replace_validated, roster};
use crate::{coverage, publish, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read;

// Do not materialize request logs or other large fields while extracting
// coverage metadata. Write the original record with its number spelling intact.
#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Scope {
    #[serde(skip_serializing, rename = "llm_usage")]
    _usage: Option<serde::de::IgnoredAny>,
    #[serde(skip_serializing)]
    start_time: Value,
    #[serde(skip_serializing)]
    scan_results: Value,
    run_id: Value,
    run_name: Value,
    status: Value,
    targets_info: Value,
    scan_mode: Value,
    scope_mode: Value,
    diff_scope: Value,
    instruction: Value,
}

pub(super) fn save(
    input: &str,
    cache: &mut provenance::Cache,
    usage: Option<&str>,
) -> Result<String> {
    let mut parts = input.splitn(5, '\t');
    let file = path(parts.next().ok_or("missing path")?)?;
    let root = file.parent().ok_or("missing directory")?;
    let record = parts.next().ok_or("missing run")?;
    let tool_version: Option<String> =
        serde_json::from_str(parts.next().ok_or("missing version")?)?;
    let reports = parts.next().ok_or("missing reports")?;
    let snapshot = parts.next().ok_or("missing coverage")?;
    // The host omits llm_usage when the worker owns the ledger. Scope's
    // deserializer rejects duplicate usage fields before any writes.
    let combined;
    let record = if let Some(usage) = usage {
        let source = record.trim();
        if !source.starts_with('{') || !source.ends_with('}') {
            return Err("expected run object".into());
        }
        let fields = source[1..source.len() - 1].trim();
        let separator = if fields.is_empty() { "" } else { "," };
        combined = format!(r#"{{{fields}{separator}"llm_usage":{usage}}}"#);
        &combined
    } else {
        record
    };
    let record = public_record(record)?;
    let mut warnings = Vec::new();
    let scope: Scope = serde_json::from_str(&record.text)?;
    if scope.scan_results.is_object() {
        let text = crate::render::sections(&scope.scan_results);
        publish::run(
            "executive",
            &root.join("penetration_test_report.md"),
            text.as_bytes(),
            std::io::sink(),
        )?;
    }
    // Empty findings after a deletion must clear the old CSV and JSON too.
    let receipt = if reports.trim() != "[]" || record.has_withdrawals {
        publish::sync_findings(root, reports.as_bytes())?
    } else {
        publish::Publication::default()
    };
    let mut document = Value::Null;
    if snapshot != "null" {
        let result = (|| -> Result<()> {
            let mut payload: Value = serde_json::from_str(snapshot)?;
            if !payload.is_object() {
                return Err("invalid coverage".into());
            }
            if payload.get("risk_skills").is_some() || payload.get("risk_phrasings").is_some() {
                let agents = roster::agents(&file).unwrap_or_else(|_| {
                    warnings.push("coverage roster");
                    Vec::new()
                });
                payload["agents"] = Value::Array(agents);
            }
            payload["findings"] = json!(receipt.count);
            payload["run"] = serde_json::to_value(&scope)?;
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
    let git = std::env::var_os("STRIX_LOCAL_GIT").map(std::path::PathBuf::from);
    let context = cache.resolve(
        &file,
        &scope.run_id,
        &scope.start_time,
        &scope.targets_info,
        git.as_deref(),
    )?;
    let envelope = serde_json::to_vec(&json!({"tool_version":tool_version,
        "repository_context":context,"coverage":document}))?;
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
    replace_validated(&file, &record.text)?;
    Ok(json!({"published":receipt.published,"warnings":warnings}).to_string())
}
