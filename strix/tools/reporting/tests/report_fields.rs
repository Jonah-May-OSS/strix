//! Exercise the installed reporting extension and the records it persists.
//! Start with a valid advisory so each negative case isolates one constraint.
mod common;
use common::run;
use pyo3::prelude::*;
use serde_json::{json, Value};

const EVIDENCE: &str = "src/render.ts:14 imports the package.";
const REASON: &str = "Only scripts/import.py reaches the sink, so the impact is availability only.";

fn breakdown() -> Value {
    json!({"attack_vector":"N","attack_complexity":"L","privileges_required":"N",
        "user_interaction":"N","scope":"U","confidentiality":"N","integrity":"N","availability":"H"})
}

fn local_breakdown() -> Value {
    json!({"attack_vector":"L","attack_complexity":"H","privileges_required":"H",
        "user_interaction":"N","scope":"U","confidentiality":"L","integrity":"L","availability":"N"})
}

fn advisory() -> Value {
    json!({
        "title":"CVE-2021-23337 in lodash 4.17.20","description":"Command injection via template.",
        "target":"repo/package.json","cve":"CVE-2021-23337","package_name":"lodash",
        "installed_version":"4.17.20","impact":"Arbitrary command execution.",
        "remediation_steps":"Upgrade to 4.17.21.","assumptions":"Assumes the template sink is reachable.",
        "package_ecosystem":"npm","manifest_path":"package-lock.json","fixed_version":"4.17.21",
        "cwe":"CWE-94","advisory_cvss":7.2,"technical_analysis":null,"fix_effort":"trivial",
        "reachability":"not_reachable","reachability_evidence":EVIDENCE,
        "contextual_cvss_breakdown":breakdown(),"contextual_cvss_reasoning":REASON
    })
}

fn submit(fields: Value, errors: &[&str]) -> PyResult<Value> {
    create("_do_create_dependency", fields, errors)
}

fn create(method: &str, fields: Value, errors: &[&str]) -> PyResult<Value> {
    let mut stored = Value::Null;
    run(|r| {
        let py = r.state.py();
        let json = py.import("json")?;
        let args = json.call_method1("loads", (fields.to_string(),))?;
        let op = r.tools.call_method(method, (), Some(args.cast()?))?;
        let result = py.import("asyncio")?.call_method1("run", (op,))?;
        let reports = r.state.getattr("vulnerability_reports")?;
        assert_eq!(
            result.get_item("success")?.extract::<bool>()?,
            errors.is_empty(),
            "{result}"
        );
        if errors.is_empty() {
            assert_eq!(reports.len()?, 1);
            let row = reports.get_item(0)?;
            assert!(result.get_item("severity")?.eq(row.get_item("severity")?)?);
            let raw = json.call_method1("dumps", (row,))?.extract::<String>()?;
            stored = serde_json::from_str(&raw).unwrap();
        } else {
            assert!(reports.is_empty()?);
            let messages = result.get_item("errors")?.extract::<Vec<String>>()?;
            for expected in errors {
                assert!(
                    messages.iter().any(|m| m.contains(expected)),
                    "missing {expected:?} in {messages:?}"
                );
            }
        }
        Ok(())
    })?;
    Ok(stored)
}

#[test]
fn class_and_metadata() -> PyResult<()> {
    let report = submit(advisory(), &[])?;
    assert_eq!(report["finding_class"], "dependency_cve");
    assert_eq!(report["cve"], "CVE-2021-23337");
    assert_eq!(report["severity"], "high");
    assert!(report["evidence"].as_str().unwrap().starts_with("**Advisory evidence:** `CVE-2021-23337` applies to `lodash` at installed version `4.17.20`. The advisory is fixed in `4.17.21`."));
    let meta = &report["dependency_metadata"];
    let score = meta["contextual_cvss_score"].as_f64().unwrap();
    assert!((score - 7.5).abs() <= 0.05);
    assert_eq!(
        *meta,
        json!({
            "package_name":"lodash","installed_version":"4.17.20","advisory_cvss":7.2,"package_ecosystem":"npm",
            "manifest_path":"package-lock.json","fixed_version":"4.17.21","reachability":"not_reachable",
            "reachability_evidence":EVIDENCE,"contextual_cvss_breakdown":breakdown(),
            "contextual_cvss_score":score,"contextual_cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            "contextual_cvss_reasoning":REASON
        })
    );
    Ok(())
}

#[test]
fn transitive_chain() -> PyResult<()> {
    let mut fields = advisory();
    let parent = "express@4.18.1";
    let chain = "express@4.18.1 > body-parser@1.20.0 > qs@6.10.2";
    fields["title"] = json!("CVE-2022-24999 in qs 6.10.2");
    fields["cve"] = json!("CVE-2022-24999");
    fields["package_name"] = json!("qs");
    fields["installed_version"] = json!("6.10.2");
    fields["fixed_version"] = json!("6.10.3");
    fields["introduced_by"] = json!(parent);
    fields["dependency_path"] = json!(chain);
    let report = submit(fields, &[])?;
    let meta = &report["dependency_metadata"];
    assert_eq!(meta["introduced_by"], parent);
    assert_eq!(meta["dependency_path"], chain);
    let evidence = report["evidence"].as_str().unwrap();
    assert!(evidence.contains(
        "**Transitive dependency:** introduced by the direct dependency `express@4.18.1`."
    ));
    assert!(evidence
        .contains("**Dependency chain:** `express@4.18.1 > body-parser@1.20.0 > qs@6.10.2`"));
    Ok(())
}

#[test]
fn blank_chain_fields_are_omitted() -> PyResult<()> {
    let mut fields = advisory();
    fields["introduced_by"] = json!("  ");
    fields["dependency_path"] = Value::Null;
    let report = submit(fields, &[])?;
    for key in ["introduced_by", "dependency_path"] {
        assert!(report["dependency_metadata"].get(key).is_none());
    }
    Ok(())
}

#[test]
fn persists_code_locations() -> PyResult<()> {
    let mut fields = advisory();
    fields["reachability"] = json!("reachable");
    fields["code_locations"] = json!([{"file":"src/render.ts","start_line":14,"end_line":14,"snippet":"const merge = require('lodash').merge","label":"imports the vulnerable package"}]);
    let report = submit(fields, &[])?;
    let loc = &report["code_locations"][0];
    assert_eq!(loc["file"], "src/render.ts");
    assert_eq!(loc["label"], "imports the vulnerable package");
    Ok(())
}

fn proposed_fix() -> Value {
    let mut fields = advisory();
    fields["code_locations"] = json!([{"file":"package-lock.json","start_line":10,"end_line":10,
        "fix_before":"\"lodash\": \"4.17.20\"","fix_after":"\"lodash\": \"4.17.21\""}]);
    fields
}

#[test]
fn proposed_fix_requires_verification() -> PyResult<()> {
    submit(proposed_fix(), &["fix_verification"])?;
    Ok(())
}
#[test]
fn verified_fix_persists() -> PyResult<()> {
    let mut fields = proposed_fix();
    let note = "Bump verified: lockfile parses and the sink is unreachable.";
    fields["fix_verification"] = json!(note);
    let report = submit(fields, &[])?;
    let loc = &report["code_locations"][0];
    assert_eq!(loc["fix_before"], "\"lodash\": \"4.17.20\"");
    assert_eq!(loc["fix_after"], "\"lodash\": \"4.17.21\"");
    assert_eq!(report["fix_verification"], note);
    Ok(())
}

#[test]
fn unusable_locations_fail_instead_of_disappearing() -> PyResult<()> {
    let mut fields = advisory();
    fields["code_locations"] = json!([{"file":"/abs/path.ts","snippet":"require('lodash')"}]);
    submit(fields, &["dropped as unusable"])?;
    Ok(())
}

#[test]
fn zero_contextual_impact_is_informational() -> PyResult<()> {
    let mut fields = advisory();
    fields["advisory_cvss"] = json!(0.0);
    fields["reachability"] = json!("not_applicable");
    fields["reachability_evidence"] = json!("No file imports the package.");
    fields["contextual_cvss_breakdown"]["availability"] = json!("N");
    fields["contextual_cvss_reasoning"] = json!("No application code imports the package.");
    let report = submit(fields, &[])?;
    assert_eq!(report["severity"], "info");
    assert_eq!(report["cvss"], 0.0);
    Ok(())
}

#[test]
fn reachability_does_not_override_rating() -> PyResult<()> {
    let mut fields = advisory();
    let evidence = "src/render.ts:14 calls `_.template()`.";
    fields["reachability"] = json!("reachable");
    fields["reachability_evidence"] = json!(evidence);
    let report = submit(fields, &[])?;
    let meta = &report["dependency_metadata"];
    assert_eq!(meta["reachability"], "reachable");
    assert_eq!(meta["reachability_evidence"], evidence);
    assert!(report["evidence"]
        .as_str()
        .unwrap()
        .contains("**Usage analysis:**"));
    assert_eq!(report["severity"], "high");
    Ok(())
}

#[test]
fn contextual_rating_determines_severity() -> PyResult<()> {
    let mut fields = advisory();
    fields["reachability"] = json!("reachable");
    fields["reachability_evidence"] = json!("scripts/import.py:88 calls `_.template()`.");
    fields["contextual_cvss_breakdown"] = local_breakdown();
    let reason = "Only scripts/import.py reaches the sink.";
    fields["contextual_cvss_reasoning"] = json!(reason);
    let report = submit(fields, &[])?;
    let meta = &report["dependency_metadata"];
    assert_eq!(meta["advisory_cvss"], 7.2);
    assert_eq!(meta["contextual_cvss_breakdown"], local_breakdown());
    assert_eq!(
        meta["contextual_cvss_vector"],
        "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:N"
    );
    assert!((meta["contextual_cvss_score"].as_f64().unwrap() - 3.0).abs() <= 0.05);
    assert_eq!(meta["contextual_cvss_reasoning"], reason);
    assert_eq!(report["cvss"], meta["contextual_cvss_score"]);
    assert_eq!(report["severity"], "low");
    Ok(())
}

macro_rules! reject {
    ($name:ident,$key:literal,$value:expr,$($message:literal),+) => {
        #[test]
        fn $name()->PyResult<()>{
            let mut fields=advisory();
            if let Some(value)=$value{
                fields[$key]=value;
            }else{
                fields.as_object_mut().unwrap().remove($key);
            }
            submit(fields,&[$($message),+])?;
            Ok(())
        }
    };
}
reject!(
    unknown_reachability,
    "reachability",
    Some(json!("not_exploitable")),
    "Invalid reachability"
);
reject!(
    missing_verdict,
    "reachability",
    None,
    "reachability is required"
);
reject!(
    missing_advisory_score,
    "advisory_cvss",
    Some(Value::Null),
    "advisory_cvss is required"
);
reject!(bad_cve, "cve", Some(json!("not-a-cve")), "CVE");
reject!(
    missing_ecosystem,
    "package_ecosystem",
    Some(json!("")),
    "package_ecosystem"
);
reject!(
    missing_manifest,
    "manifest_path",
    Some(Value::Null),
    "manifest_path is required"
);
reject!(
    missing_context,
    "contextual_cvss_breakdown",
    None,
    "contextual_cvss_breakdown is required"
);
reject!(
    incomplete_context,
    "contextual_cvss_breakdown",
    Some(json!({"attack_vector":"L","attack_complexity":"Z"})),
    "attack_complexity",
    "privileges_required"
);
reject!(
    missing_reason,
    "contextual_cvss_reasoning",
    Some(json!("   ")),
    "contextual_cvss_reasoning is required"
);
reject!(
    absolute_manifest,
    "manifest_path",
    Some(json!("/etc/passwd")),
    "manifest_path"
);
reject!(
    parent_manifest,
    "manifest_path",
    Some(json!("..\\pom.xml")),
    "manifest_path"
);
reject!(
    nested_parent_manifest,
    "manifest_path",
    Some(json!("services/../pom.xml")),
    "manifest_path"
);
reject!(
    dot_manifest,
    "manifest_path",
    Some(json!("./package.json")),
    "manifest_path"
);
reject!(
    drive_manifest,
    "manifest_path",
    Some(json!("C:/repo/pom.xml")),
    "manifest_path"
);

#[test]
fn reachability_requires_evidence() -> PyResult<()> {
    let mut fields = advisory();
    fields["reachability"] = json!("not_applicable");
    fields
        .as_object_mut()
        .unwrap()
        .remove("reachability_evidence");
    submit(fields, &["reachability_evidence is required"])?;
    Ok(())
}

fn finding_fields(overrides: Value) -> Value {
    let mut fields = json!({
        "title":"X","description":"d","impact":"i","target":"t","technical_analysis":"ta",
        "poc_description":"p","poc_script_code":"c","remediation_steps":"r","evidence":"e",
        "assumptions":"a","counterevidence":"No guard found on this path.","confidence":"high",
        "severity_change_conditions":"Proof of internet exposure would raise it.","fix_effort":"low",
        "cvss_breakdown":{"attack_vector":"N","attack_complexity":"L","privileges_required":"N",
            "user_interaction":"N","scope":"U","confidentiality":"H","integrity":"H","availability":"H"},
        "endpoint":null,"method":null,"cve":null,"cwe":null,"code_locations":null
    });
    fields
        .as_object_mut()
        .unwrap()
        .extend(overrides.as_object().unwrap().clone());
    fields
}
fn finding(overrides: Value, errors: &[&str]) -> PyResult<Value> {
    create("_do_create", finding_fields(overrides), errors)
}

#[test]
fn persists_analysis_and_normalizes_fields() -> PyResult<()> {
    let fields = json!({
        "title":"Output formatting","target":"https://app.example.com","endpoint":"/search","method":"GET",
        "cwe":"CWE-79","evidence":"Response echoes the payload verbatim.",
        "assumptions":"Assumes a victim opens a crafted link.",
        "counterevidence":"No output encoding or CSP observed on this response.",
        "confidence":"HIGH","severity_change_conditions":"A strict CSP would lower the severity.",
        "fix_effort":"LOW","http_exchange_ids":["1042","1042","1088"],"fix_pr_body":"## Fix\nEncode output."
    });
    let row = finding(fields.clone(), &[])?;
    for key in [
        "evidence",
        "assumptions",
        "fix_pr_body",
        "counterevidence",
        "severity_change_conditions",
    ] {
        assert_eq!(row[key], fields[key]);
    }
    assert_eq!(row["fix_effort"], "low");
    assert_eq!(row["confidence"], "high");
    assert_eq!(row["finding_class"], "dynamic");
    assert_eq!(row["http_exchange_ids"], json!(["1042", "1088"]));
    Ok(())
}

#[test]
fn requires_evidence_and_assumptions() -> PyResult<()> {
    finding(
        json!({"evidence":"   ","assumptions":""}),
        &["Evidence", "Assumptions"],
    )?;
    Ok(())
}
#[test]
fn rejects_invalid_effort() -> PyResult<()> {
    finding(json!({"fix_effort":"enormous"}), &["fix_effort"])?;
    Ok(())
}
#[test]
fn requires_counterevidence() -> PyResult<()> {
    finding(json!({"counterevidence":"   "}), &["Counterevidence"])?;
    Ok(())
}
#[test]
fn requires_severity_change_conditions() -> PyResult<()> {
    finding(
        json!({"severity_change_conditions":""}),
        &["severity_change_conditions"],
    )?;
    Ok(())
}
#[test]
fn rejects_invalid_confidence() -> PyResult<()> {
    finding(json!({"confidence":"pretty sure"}), &["confidence"])?;
    Ok(())
}
#[test]
fn lower_confidence_requires_rationale() -> PyResult<()> {
    finding(json!({"confidence":"medium"}), &["confidence_rationale"])?;
    Ok(())
}
#[test]
fn stores_medium_confidence_with_rationale() -> PyResult<()> {
    let reason = "Static-only trace; could not stand up the service.";
    let row = finding(
        json!({"confidence":"medium","confidence_rationale":reason}),
        &[],
    )?;
    assert_eq!(row["confidence"], "medium");
    assert_eq!(row["confidence_rationale"], reason);
    Ok(())
}

fn patch_location() -> Value {
    json!([{"file":"app/views.py","start_line":10,"end_line":12,
        "fix_before":"return original","fix_after":"return corrected"}])
}

#[test]
fn finding_fix_requires_verification() -> PyResult<()> {
    finding(
        json!({"code_locations":patch_location()}),
        &["fix_verification"],
    )?;
    Ok(())
}
#[test]
fn finding_fix_verification_persists() -> PyResult<()> {
    let note="Ran the focused view tests and checked both sibling call sites. The normal response and error path are unchanged.";
    let row = finding(
        json!({"code_locations":patch_location(),"fix_verification":note}),
        &[],
    )?;
    assert_eq!(row["fix_verification"], note);
    Ok(())
}
#[test]
fn informational_location_needs_no_verification() -> PyResult<()> {
    let row = finding(
        json!({"code_locations":[{"file":"app/views.py","start_line":10,"end_line":12,"snippet":"return original"}]}),
        &[],
    )?;
    assert!(row.get("fix_verification").is_none());
    Ok(())
}

#[test]
fn formatting_guidance() -> PyResult<()> {
    run(|r| {
        let desc = |key: &str| -> PyResult<String> {
            Ok(r.tools
                .getattr(key)?
                .getattr("description")?
                .extract::<String>()?
                .to_lowercase())
        };
        let vuln = desc("create_vulnerability_report")?;
        assert!(vuln.contains("markdown") && vuln.contains("fenced code"));
        let dep = desc("create_dependency_report")?;
        assert!(dep.contains("cve") && dep.contains("reachab"));
        let finish = r
            .state
            .py()
            .import("strix.tools.finish.tool")?
            .getattr("finish_scan")?
            .getattr("description")?
            .extract::<String>()?;
        for phrase in [
            "markdown",
            "section body",
            "do not start a field with a heading",
        ] {
            assert!(finish.to_lowercase().contains(phrase));
        }
        let (_, example) = finish.split_once("Example (abbreviated").unwrap();
        for line in example.lines() {
            let s = line.trim_start();
            let rest = s.trim_start_matches('#');
            assert!(
                !(1..=6).contains(&(s.len() - rest.len()))
                    || !rest.starts_with(char::is_whitespace)
            );
        }
        Ok(())
    })
}

#[test]
fn git_blame_is_a_trailing_note() -> PyResult<()> {
    run(|r| {
        let desc = r
            .tools
            .getattr("create_vulnerability_report")?
            .getattr("description")?
            .extract::<String>()?;
        assert_eq!(desc.matches("blame").count(), 1);
        let (_, tail) = desc.split_once("Nice to have:").unwrap();
        assert!(
            tail.contains("git blame")
                && tail.contains("technical_analysis")
                && !tail.contains("Example")
        );
        assert!(!r
            .tools
            .getattr("update_vulnerability_report")?
            .getattr("description")?
            .contains("blame")?);
        Ok(())
    })
}

#[test]
fn schema_exposes_report_fields() -> PyResult<()> {
    run(|r| {
        let schema = |name: &str| r.tools.getattr(name)?.getattr("params_json_schema");
        let props = schema("create_vulnerability_report")?.get_item("properties")?;
        for key in [
            "evidence",
            "assumptions",
            "fix_effort",
            "fix_pr_body",
            "http_exchange_ids",
        ] {
            assert!(props.contains(key)?);
        }
        let dep = schema("create_dependency_report")?;
        for key in [
            "package_name",
            "installed_version",
            "cve",
            "advisory_cvss",
            "reachability",
            "reachability_evidence",
            "manifest_path",
        ] {
            assert!(dep.get_item("properties")?.contains(key)?);
        }
        for key in ["package_ecosystem", "advisory_cvss"] {
            assert!(dep.get_item("required")?.contains(key)?);
        }
        Ok(())
    })
}

#[test]
fn schema_exposes_fix_verification() -> PyResult<()> {
    run(|r| {
        assert!(r
            .tools
            .getattr("create_vulnerability_report")?
            .getattr("params_json_schema")?
            .get_item("properties")?
            .contains("fix_verification")?);
        Ok(())
    })
}

#[test]
fn contextual_schema_documents_evidence() -> PyResult<()> {
    run(|r| {
        let props = r
            .tools
            .getattr("create_dependency_report")?
            .getattr("params_json_schema")?
            .get_item("properties")?;
        for (key, phrase) in [
            ("contextual_cvss_breakdown", "source-to-sink"),
            ("reachability_evidence", "source-to-sink"),
            ("contextual_cvss_reasoning", "file:line"),
        ] {
            assert!(props
                .get_item(key)?
                .get_item("description")?
                .extract::<String>()?
                .to_lowercase()
                .contains(phrase));
        }
        Ok(())
    })
}

#[path = "common/filing.rs"]
mod filing;
