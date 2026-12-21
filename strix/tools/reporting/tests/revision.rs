//! Verify validation, identity, rating and artifact consistency on edits.
mod common;
#[path = "common/record.rs"]
mod record;
use common::run;
use pyo3::prelude::*;
use record::{filed, AUTHOR, ID};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

fn vector() -> Value {
    json!({"attack_vector":"N","attack_complexity":"L","privileges_required":"N",
        "user_interaction":"N","scope":"U","confidentiality":"H","integrity":"H","availability":"H"})
}
fn old_vector() -> Value {
    let mut v = vector();
    v["confidentiality"] = json!("L");
    v
}
fn dependency() -> Value {
    let mut row = filed();
    row["finding_class"] = json!("dependency_cve");
    row["dependency_metadata"] = json!({"package_name":"directus","installed_version":"11.5.1"});
    row
}
fn rated() -> Value {
    let mut row = dependency();
    row["dependency_metadata"] = json!({
        "package_name":"directus","installed_version":"11.5.1","manifest_path":"package-lock.json",
        "advisory_cvss":9.8,"contextual_cvss_breakdown":old_vector(),"contextual_cvss_score":5.3,
        "contextual_cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "contextual_cvss_reasoning":"The vulnerable API is imported but never called."
    });
    row
}

struct Revision {
    result: Value,
    row: Value,
    markdown: String,
}

fn revise(original: Value, fields: Value, options: Value, fail: bool) -> PyResult<Revision> {
    let mut revision = None;
    run(|r| {
        let py = r.state.py();
        let json = py.import("json")?;
        let decode = |v: &Value| json.call_method1("loads", (v.to_string(),));
        let encode = |obj: &Bound<'_, PyAny>| -> PyResult<Value> {
            let raw = json.call_method1("dumps", (obj,))?.extract::<String>()?;
            Ok(serde_json::from_str(&raw).unwrap())
        };
        let initial = decode(&original)?;
        r.state
            .getattr("vulnerability_reports")?
            .call_method1("append", (&initial,))?;
        if fail {
            let mock = py.import("unittest.mock")?.call_method0("Mock")?;
            mock.setattr(
                "side_effect",
                py.import("builtins")?
                    .call_method1("RuntimeError", ("persistence failed",))?,
            )?;
            r.state.setattr("vulnerability_updated_callback", mock)?;
        }
        let mut args =
            json!({"report_id":ID,"update_reason":"Correcting the record.","fields":fields});
        args.as_object_mut()
            .unwrap()
            .extend(options.as_object().unwrap().clone());
        let result = encode(&r.tools.call_method(
            "_do_update",
            (),
            Some(decode(&args)?.cast()?),
        )?)?;
        let reports = r.state.getattr("vulnerability_reports")?;
        assert_eq!(reports.len()?, 1);
        let row = encode(&reports.get_item(0)?)?;
        let markdown = if result["success"] == true {
            assert_eq!(encode(&initial)?, row);
            let path = r.state.getattr("_run_dir")?.extract::<PathBuf>()?;
            fs::read_to_string(path.join("vulnerabilities/vuln-0009.md"))?
        } else {
            assert_eq!(result["success"], false);
            assert_eq!(
                row, original,
                "a rejected revision changed the stored record"
            );
            String::new()
        };
        revision = Some(Revision {
            result,
            row,
            markdown,
        });
        Ok(())
    })?;
    Ok(revision.unwrap())
}
fn update(row: Value, fields: Value) -> PyResult<Revision> {
    revise(row, fields, json!({}), false)
}

fn invalid(row: Value, fields: Value, expected: &[&str]) -> PyResult<()> {
    let edit = update(row, fields)?;
    assert_eq!(edit.result["success"], false);
    for text in expected {
        assert!(
            edit.result["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e.as_str().unwrap().contains(text)),
            "{}",
            edit.result
        );
    }
    Ok(())
}

#[test]
fn exchange_ids_are_deduplicated() -> PyResult<()> {
    let edit = update(filed(), json!({"http_exchange_ids":["204","204","205"]}))?;
    assert_eq!(edit.result["success"], true);
    assert_eq!(edit.row["http_exchange_ids"], json!(["204", "205"]));
    Ok(())
}

#[test]
fn persistence_error_leaves_original_intact() -> PyResult<()> {
    let edit = revise(
        filed(),
        json!({"http_exchange_ids":["204"]}),
        json!({}),
        true,
    )?;
    assert_eq!(edit.result["success"], false);
    assert!(edit.result["error"]
        .as_str()
        .unwrap()
        .contains("persistence failed"));
    assert_eq!(edit.result["report_id"], ID);
    Ok(())
}

#[test]
fn revision_keeps_author_and_publishes_new_score() -> PyResult<()> {
    let reviewer = "Validation Agent";
    let reason = "Reproduced twice in the test fixture.";
    let edit = revise(
        filed(),
        json!({
            "poc_script_code":"sample transcript 204","confidence":"HIGH",
            "confidence_rationale":"Confirmed twice.","cvss_breakdown":vector(),
            "severity_change_conditions":"A guard before the write would remove the impact."
        }),
        json!({"update_reason":reason,"agent_id":"834f79fb","agent_name":reviewer}),
        false,
    )?;
    let result = edit.result;
    assert_eq!(result["success"], true);
    assert_eq!(result["action"], "updated");
    assert_eq!(result["severity"], "critical");
    assert_eq!(result["cvss_score"], 9.8);
    assert!(result["updated_fields"]
        .as_array()
        .unwrap()
        .contains(&json!("cvss")));
    assert_eq!(edit.row["id"], ID);
    assert_eq!(edit.row["confidence"], "high");
    assert_eq!(edit.row["agent_id"], AUTHOR);
    let history = &edit.row["update_history"][0];
    assert_eq!(history["agent_name"], reviewer);
    assert_eq!(history["reason"], reason);
    assert!(edit.markdown.contains("sample transcript 204"));
    Ok(())
}

fn refused(id: &str, reason: &str, fields: Value, message: &str) -> PyResult<()> {
    let edit = revise(
        filed(),
        fields,
        json!({"report_id":id,"update_reason":reason}),
        false,
    )?;
    assert_eq!(edit.result["success"], false);
    assert!(edit.result["error"].as_str().unwrap().contains(message));
    Ok(())
}
#[test]
fn empty_id() -> PyResult<()> {
    refused(
        "  ",
        "reason",
        json!({"impact":"x"}),
        "report_id cannot be empty",
    )
}
#[test]
fn empty_reason() -> PyResult<()> {
    refused(
        ID,
        "  ",
        json!({"impact":"x"}),
        "update_reason cannot be empty",
    )
}
#[test]
fn empty_change() -> PyResult<()> {
    refused(ID, "reason", json!({}), "No fields to update")
}
#[test]
fn unknown_report() -> PyResult<()> {
    refused("vuln-0404", "reason", json!({"impact":"x"}), "not found")
}

#[test]
fn validation_returns_all_errors_together() -> PyResult<()> {
    let mut v = vector();
    v["attack_vector"] = json!("X");
    invalid(
        filed(),
        json!({"confidence":"very high","fix_effort":"weeks","cvss_breakdown":v,"cve":"CVE-BAD"}),
        &["confidence", "fix_effort", "attack_vector", "CVE"],
    )
}
#[test]
fn patch_requires_verification() -> PyResult<()> {
    invalid(
        filed(),
        json!({"code_locations":[{"file":"api/src/controllers/files.ts","start_line":42,
        "fix_before":"save(record)","fix_after":"validate(record); save(record)"}]}),
        &["fix_verification"],
    )
}
#[test]
fn unchanged_report() -> PyResult<()> {
    let edit = update(filed(), json!({"confidence":"low"}))?;
    assert_eq!(edit.result["success"], false);
    assert!(edit.result["error"]
        .as_str()
        .unwrap()
        .contains("already says this"));
    assert_eq!(edit.result["report_id"], ID);
    Ok(())
}

#[test]
fn schema_requires_id_and_reason() -> PyResult<()> {
    run(|r| {
        let tool = r.tools.getattr("update_vulnerability_report")?;
        let schema = tool.getattr("params_json_schema")?;
        let required = schema.get_item("required")?;
        assert!(required.contains("report_id")? && required.contains("update_reason")?);
        let props = schema.get_item("properties")?;
        assert!(props.contains("cvss_breakdown")? && !props.contains("id")?);
        assert!(tool.getattr("description")?.contains("not deduplication")?);
        Ok(())
    })
}

fn sorted(fields: &Value) -> Vec<&str> {
    let mut keys: Vec<_> = fields
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    keys.sort_unstable();
    keys
}
#[test]
fn dependency_rejects_dynamic_fields() -> PyResult<()> {
    let edit = update(
        dependency(),
        json!({"poc_script_code":"sample","endpoint":"/files/{uuid}","cvss_breakdown":vector()}),
    )?;
    assert_eq!(edit.result["success"], false);
    assert!(edit.result["error"]
        .as_str()
        .unwrap()
        .contains("dependency_cve"));
    assert_eq!(
        sorted(&edit.result["rejected_fields"]),
        ["endpoint", "poc_script_code"]
    );
    Ok(())
}

#[test]
fn dependency_revision_replaces_only_contextual_rating() -> PyResult<()> {
    let reason = "routes/upload.ts:88 reaches the affected parser with user input.";
    let edit = update(
        rated(),
        json!({"cvss_breakdown":vector(),"contextual_cvss_reasoning":reason}),
    )?;
    assert_eq!(edit.result["success"], true);
    assert_eq!(edit.result["severity"], "critical");
    let row = edit.row;
    assert_eq!(row["severity"], "critical");
    assert_eq!(row["cvss"], 9.8);
    assert!(row.get("cvss_breakdown").is_none() && row.get("contextual_cvss_reasoning").is_none());
    assert_eq!(row["finding_class"], "dependency_cve");
    let mut expected = rated()["dependency_metadata"].clone();
    expected["contextual_cvss_breakdown"] = vector();
    expected["contextual_cvss_score"] = json!(9.8);
    expected["contextual_cvss_vector"] = json!("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expected["contextual_cvss_reasoning"] = json!(reason);
    assert_eq!(row["dependency_metadata"], expected);
    let history = row["update_history"].as_array().unwrap().last().unwrap();
    assert_eq!(history["previous_severity"], "medium");
    assert_eq!(
        sorted(&history["fields"]),
        ["cvss", "dependency_metadata", "severity"]
    );
    Ok(())
}

#[test]
fn rerating_requires_reasoning() -> PyResult<()> {
    invalid(
        rated(),
        json!({"cvss_breakdown":vector()}),
        &["contextual_cvss_reasoning"],
    )
}
#[test]
fn reasoning_alone_keeps_rating() -> PyResult<()> {
    let reason = "lib/parser.ts imports it; no call site reaches it.";
    let edit = update(rated(), json!({"contextual_cvss_reasoning":reason}))?;
    assert_eq!(edit.result["success"], true);
    assert_eq!(
        edit.result["updated_fields"],
        json!(["dependency_metadata"])
    );
    assert_eq!(edit.row["severity"], "medium");
    assert_eq!(edit.row["cvss"], 5.3);
    let mut expected = rated()["dependency_metadata"].clone();
    expected["contextual_cvss_reasoning"] = json!(reason);
    assert_eq!(edit.row["dependency_metadata"], expected);
    Ok(())
}
#[test]
fn reasoning_requires_rating() -> PyResult<()> {
    invalid(
        dependency(),
        json!({"contextual_cvss_reasoning":"Reachable."}),
        &["cvss_breakdown is required"],
    )
}
#[test]
fn dynamic_record_rejects_contextual_reasoning() -> PyResult<()> {
    let edit = update(
        filed(),
        json!({"cvss_breakdown":vector(),"contextual_cvss_reasoning":"Reachable."}),
    )?;
    assert_eq!(edit.result["success"], false);
    assert_eq!(
        edit.result["rejected_fields"],
        json!(["contextual_cvss_reasoning"])
    );
    Ok(())
}
#[test]
fn legacy_metadata_identifies_dependency() -> PyResult<()> {
    let mut old = dependency();
    old.as_object_mut().unwrap().remove("finding_class");
    let edit = update(
        old,
        json!({"poc_script_code":"sample","cvss_breakdown":vector()}),
    )?;
    assert_eq!(edit.result["success"], false);
    assert!(edit.result["error"]
        .as_str()
        .unwrap()
        .contains("dependency_cve"));
    Ok(())
}
#[test]
fn dependency_prose_is_editable() -> PyResult<()> {
    let mut row = filed();
    row["finding_class"] = json!("dependency_cve");
    let text = "Upgrade to 11.5.2 or later.";
    let edit = update(row, json!({"remediation_steps":text}))?;
    assert_eq!(edit.result["success"], true);
    assert_eq!(edit.row["remediation_steps"], text);
    assert_eq!(edit.row["finding_class"], "dependency_cve");
    Ok(())
}
#[test]
fn invalid_code_location() -> PyResult<()> {
    invalid(
        filed(),
        json!({"code_locations":[{"label":"the file write"}]}),
        &["start_line"],
    )
}
