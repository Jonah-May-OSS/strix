use super::build;
use serde_json::{json, Value};

fn finding() -> Value {
    json!({"id":"one","title":"Sample","severity":"critical","cwe":"CWE-89","code_locations":[{"file":"app.py","start_line":4}]})
}

fn run(input: Value) -> Value {
    build(&input).unwrap()["runs"][0].take()
}

#[test]
fn schema_version_and_physical_location() {
    let doc = build(&json!({"reports":[finding()],"tool_version":"9.9.9"})).unwrap();
    assert_eq!(doc["version"], "2.1.0");
    assert!(doc["$schema"].as_str().unwrap().contains("2.1.0"));
    let r = &doc["runs"][0];
    let driver = &r["tool"]["driver"];
    assert_eq!(driver["name"], "Strix");
    assert_eq!(driver["version"], "9.9.9");
    let loc = &r["results"][0]["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], "app.py");
    assert_eq!(loc["region"]["startLine"], 4);
    assert!(r["results"][0].get("fixes").is_none());
    assert!(r.get("versionControlProvenance").is_none() && r.get("automationDetails").is_none());
    assert_eq!(run(json!({"reports":[]}))["results"], json!([]));
}

#[test]
fn fingerprints_ignore_title_but_distinguish_findings() {
    let mut other = finding();
    other["title"] = json!("Rephrased");
    let fp = |f| run(json!({"reports":[f]}))["results"][0]["partialFingerprints"].take();
    let first = fp(finding());
    assert!(first.is_object());
    assert_eq!(first, fp(other.clone()));
    other["id"] = json!("two");
    other["cwe"] = json!("CWE-78");
    other["code_locations"][0]["file"] = json!("cmd.py");
    assert_ne!(first, fp(other));
}

#[test]
fn script_body_is_private_and_calibration_is_preserved() {
    let mut f = finding();
    let props = json!({"confidence":"medium","counterevidence":"Mitigated","confidence_rationale":"Observed once","severity_change_conditions":"If removed","fix_verification":"Not retested"});
    for (k, v) in props.as_object().unwrap() {
        f[k] = v.clone();
    }
    f["poc_script_code"] = json!("PRIVATE_MARKER");
    f["poc_description"] = json!("Public description");
    let r = run(json!({"reports":[f]}));
    assert!(!r.to_string().contains("PRIVATE_MARKER"));
    let meta = &r["results"][0]["properties"]["strix"];
    for (k, v) in props.as_object().unwrap() {
        assert_eq!(&meta[k], v);
    }
    assert_eq!(meta["poc"]["script_available"], true);
    assert!(meta["poc"].get("script").is_none());
    assert_eq!(meta["poc"]["description"], "Public description");
}

#[test]
fn fix_pairs_become_replacements() {
    let mut f = finding();
    f["code_locations"] =
        json!([{"file":"app.py","start_line":4,"end_line":4,"fix_before":"old","fix_after":"new"}]);
    let r = run(json!({"reports":[f]}));
    let fixes = &r["results"][0]["fixes"];
    assert_eq!(fixes.as_array().unwrap().len(), 1);
    let change = &fixes[0]["artifactChanges"][0];
    assert_eq!(change["artifactLocation"]["uri"], "app.py");
    assert_eq!(change["replacements"][0]["deletedRegion"]["startLine"], 4);
    assert_eq!(change["replacements"][0]["insertedContent"]["text"], "new");
}

#[test]
fn logical_locations_and_synthetic_anchor() {
    for (field, kind, name) in [
        ("endpoint", "endpoint", "GET /items"),
        ("target", "resource", "https://example.com"),
    ] {
        let mut f = finding();
        f[field] = json!(name);
        if field == "target" {
            f["code_locations"] = Value::Null;
        }
        let r = run(json!({"reports":[f]}));
        let result = &r["results"][0];
        let locations = result["locations"].as_array().unwrap();
        if field == "target" {
            assert_eq!(result["properties"]["synthetic_location"], true);
            assert_eq!(
                locations[0]["physicalLocation"]["artifactLocation"]["uri"],
                "SECURITY.md"
            );
        }
        let entries: Vec<_> = locations
            .iter()
            .filter_map(|l| l["logicalLocations"].as_array())
            .flatten()
            .filter(|x| x["kind"] == kind)
            .collect();
        assert_eq!(
            entries,
            vec![&json!({"fullyQualifiedName":name,"kind":kind})]
        );
    }
}

#[test]
fn repository_provenance() {
    let r = run(
        json!({"reports":[finding()],"repository_context":{"repositoryUri":"https://github.com/acme/widget","repositoryFullName":"acme/widget","commitSha":"abc123def456","branch":"main","ref":"refs/heads/main"}}),
    );
    assert_eq!(r["automationDetails"], json!({"id":"strix/acme/widget"}));
    assert_eq!(
        r["versionControlProvenance"][0],
        json!({"repositoryUri":"https://github.com/acme/widget","revisionId":"abc123def456","branch":"main"})
    );
    assert_eq!(r["properties"]["repository"], "acme/widget");
    assert_eq!(r["properties"]["commit_sha"], "abc123def456");
    assert_eq!(r["properties"]["ref"], "refs/heads/main");
}

fn coverage(outcomes: &[&str], complete: bool) -> Value {
    let entries:Vec<_>=outcomes.iter().enumerate().map(|(i,o)|json!({"surface":format!("surface {i}"),"risk_area":"Input","outcome":o,"evidence":"Reviewed parameters","source":"agent_reported"})).collect();
    let caveats = if complete {
        vec![]
    } else {
        vec!["Budget exhausted."]
    };
    json!({"entries":entries,"completeness":{"complete":complete,"caveats":caveats}})
}

#[test]
fn coverage_kinds_and_invocation_status() {
    let r = run(
        json!({"reports":[],"coverage":coverage(&["no_issue_found","ruled_out","not_applicable","needs_follow_up"],true)}),
    );
    let rows = r["results"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for (row, kind) in rows.iter().zip(["pass", "pass", "notApplicable", "open"]) {
        assert_eq!(row["kind"], kind);
    }
    assert_eq!(rows[0]["level"], "none");
    assert!(rows[0]["message"]["text"]
        .as_str()
        .unwrap()
        .contains("Reviewed parameters"));
    let inv = &r["invocations"][0];
    assert_eq!(inv["executionSuccessful"], true);
    assert!(inv.get("toolExecutionNotifications").is_none());
    let partial = run(json!({"reports":[],"coverage":coverage(&["no_issue_found"],false)}));
    let inv = &partial["invocations"][0];
    assert_eq!(inv["executionSuccessful"], false);
    assert_eq!(
        inv["toolExecutionNotifications"][0]["message"]["text"],
        "Budget exhausted."
    );
}

#[test]
fn coverage_reuses_rules_and_does_not_duplicate_reported_findings() {
    let r = run(
        json!({"reports":[finding()],"coverage":coverage(&["reported","no_issue_found","no_issue_found"],true)}),
    );
    let rules = r["tool"]["driver"]["rules"].as_array().unwrap();
    let shared: Vec<_> = rules
        .iter()
        .filter(|rule| rule["id"].as_str().unwrap().starts_with("strix-coverage/"))
        .collect();
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0]["defaultConfiguration"]["level"], "none");
    let results = r["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["kind"].as_str().unwrap_or("fail"), "fail");
    for row in results {
        assert_eq!(
            rules[row["ruleIndex"].as_u64().unwrap() as usize]["id"],
            row["ruleId"]
        );
    }
}
