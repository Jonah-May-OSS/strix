//! Shared coverage projections for live summaries and saved reports.
use crate::Result;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const LABELS: [(&str, &str); 5] = [
    ("reported", "Finding reported"),
    ("no_issue_found", "No issue identified"),
    ("ruled_out", "Ruled out"),
    ("not_applicable", "Not applicable"),
    ("needs_follow_up", "Requires further review"),
];

fn completeness(run: &Value, agents: &[Value], reason: &Value) -> Value {
    let status = run["status"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let mut caveats = vec![];
    if matches!(status, "failed" | "interrupted" | "stopped" | "running") {
        caveats.push(format!(
            "The scan ended with status '{status}'. Coverage includes only completed work."
        ));
    }
    let mut unfinished: Vec<_> = agents
        .iter()
        .filter(|agent| {
            matches!(
                agent["status"].as_str(),
                Some("crashed" | "stopped" | "running" | "waiting")
            )
        })
        .map(|a| a["agent_name"].as_str().unwrap_or("unknown"))
        .collect();
    if !unfinished.is_empty() {
        unfinished.sort_unstable();
        caveats.push(format!(
            "{} agent(s) did not finish cleanly ({}). Their coverage may be incomplete.",
            unfinished.len(),
            unfinished.join(", ")
        ));
    }
    if let Some(value) = reason
        .as_str()
        .filter(|s| !matches!(*s, "" | "finished_by_tool" | "completed"))
    {
        caveats.push(format!(
            "The run ended via '{value}'. Some of the planned scope may remain unreviewed."
        ));
    }
    json!({"complete":caveats.is_empty(),"scan_status":status,"exit_reason":reason,"caveats":caveats})
}

// The host identifies installed skills. New classes fall back to their own words.
fn vocabulary(skills: &Value) -> Result<Value> {
    static PHRASES: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
        serde_json::from_str(include_str!("coverage_phrases.json"))
            .expect("embedded coverage vocabulary")
    });
    let mut catalog = json!({});
    for skill in skills.as_array().ok_or("expected risk skills")? {
        let key = skill.as_str().ok_or("expected skill name")?;
        catalog[key] = PHRASES.get(key).cloned().unwrap_or_else(|| json!([key]));
    }
    Ok(catalog)
}

pub(crate) fn summary(input: &Value) -> Result<Value> {
    let entries = input["entries"].as_array().ok_or("expected entries")?;
    let mut result = json!({"coverage_recorded":entries.len()});
    if entries.is_empty() {
        result["coverage_warning"] = json!(concat!(
            "No coverage was recorded for this scan. The report cannot show which ",
            "surfaces were reviewed and cleared — only what was found. Use ",
            "record_coverage during testing so future scans can report negative space."
        ));
        return Ok(result);
    }
    let agents = input["agents"].as_array().ok_or("expected agents")?;
    let gaps = skill_gaps(&vocabulary(&input["risk_skills"])?, agents, entries)?;
    let mut unresolved = Vec::new();
    let mut counts = [0; LABELS.len()];
    for row in entries {
        let outcome = row["outcome"].as_str().unwrap_or_default();
        if let Some(i) = LABELS
            .iter()
            .position(|(key, _)| key.eq_ignore_ascii_case(outcome))
        {
            counts[i] += 1;
        }
        if outcome == "needs_follow_up" {
            unresolved.push(
                json!({"surface":row["surface"].as_str().unwrap_or_default(),
                "risk_area":row["risk_area"].as_str().unwrap_or_default()}),
            );
        }
    }
    result["coverage_outcomes"] = outcomes(counts);
    if !unresolved.is_empty() {
        result["coverage_warning"] = json!(format!(
            "{} surface(s) closed as 'needs_follow_up' and remain unresolved. These should be represented in the report as areas requiring further review rather than omitted.", unresolved.len()));
        result["unresolved_surfaces"] = Value::Array(unresolved);
    }
    if !gaps.is_empty() {
        result["coverage_gap_warning"] = json!(format!(
            "{} risk class(es) assigned to agents have no coverage entry and will be published as unexamined. Record them (or a needs_follow_up row) before the report goes out.", gaps.len()));
        result["coverage_gaps"] = Value::Array(
            gaps.into_iter()
                .map(|mut gap| gap["detail"].take())
                .collect(),
        );
    }
    Ok(result)
}

fn outcomes(counts: [usize; LABELS.len()]) -> Value {
    let mut outcomes = json!({});
    for ((key, _), count) in LABELS.into_iter().zip(counts) {
        if count > 0 {
            outcomes[key] = json!(count);
        }
    }
    outcomes
}

fn normalized(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect()
}

fn skill_leaf(skill: &str) -> String {
    skill
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .trim()
        .to_lowercase()
}

fn skill_gaps(catalog: &Value, agents: &[Value], entries: &[Value]) -> Result<Vec<Value>> {
    let catalog = catalog.as_object().ok_or("expected coverage vocabulary")?;
    let mut carriers: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for agent in agents {
        let name = agent["agent_name"].as_str().ok_or("missing agent name")?;
        for skill in agent["skills"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let key = skill_leaf(skill);
            if catalog.contains_key(&key) {
                carriers.entry(key).or_default().insert(name);
            }
        }
    }
    if carriers.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<_> = entries
        .iter()
        .map(|row| {
            let area = row["risk_area"].as_str().unwrap_or_default();
            let surface = row["surface"].as_str().unwrap_or_default();
            normalized(&format!("{area} {surface}"))
        })
        .collect();
    let mut gaps = Vec::new();
    for (skill, names) in carriers {
        let phrases = catalog[&skill]
            .as_array()
            .ok_or("expected coverage phrases")?;
        let mut covered = false;
        for phrase in phrases {
            let phrase = normalized(phrase.as_str().ok_or("expected coverage phrase")?);
            let terms: Vec<_> = phrase.split_whitespace().collect();
            if !terms.is_empty()
                && rows
                    .iter()
                    .any(|row| terms.iter().all(|word| row.contains(*word)))
            {
                covered = true;
                break;
            }
        }
        if !covered {
            let names = names.into_iter().collect::<Vec<_>>().join(", ");
            gaps.push(json!({"kind":"unrecorded_risk_class","risk_area":skill.replace('_'," "),
                "detail":format!("Agent(s) {names} were assigned the '{skill}' skill, but no coverage entry records this class being assessed. Treat it as unexamined, not as clean.")}));
        }
    }
    Ok(gaps)
}

// Older callers send an already assembled gaps array. Never count those rows twice.
fn report_gaps(input: &Value, agents: &[Value], entries: &[Value]) -> Result<Vec<Value>> {
    let skills = if let Some(names) = input.get("risk_skills") {
        skill_gaps(&vocabulary(names)?, agents, entries)?
    } else if let Some(catalog) = input.get("risk_phrasings") {
        skill_gaps(catalog, agents, entries)?
    } else if let Some(skills) = input.get("skill_gaps") {
        skills
            .as_array()
            .ok_or("expected skill gaps array")?
            .clone()
    } else {
        return input["gaps"]
            .as_array()
            .cloned()
            .ok_or_else(|| "expected gaps array".into());
    };
    let mut recorded = BTreeSet::new();
    let mut gaps = Vec::new();
    for entry in entries {
        if let Some(id) = entry["agent_id"].as_str().filter(|s| !s.is_empty()) {
            recorded.insert(id.to_owned());
        } else if entry["agent_id"].is_number() && entry["agent_id"] != 0 {
            recorded.insert(entry["agent_id"].to_string());
        }
        if entry["outcome"] == "needs_follow_up" {
            let detail = entry["evidence"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("Left open without a stated reason.");
            gaps.push(json!({
                "kind":"needs_follow_up", "detail":detail,
                "surface":entry.get("surface").cloned().unwrap_or(json!("")),
                "risk_area":entry.get("risk_area").cloned().unwrap_or(json!(""))
            }));
        }
    }
    gaps.extend(skills);
    for agent in agents {
        if (agents.len() > 1 && agent["is_root"] == true)
            || agent["agent_id"]
                .as_str()
                .is_some_and(|id| recorded.contains(id))
        {
            continue;
        }
        let name = agent["agent_name"].as_str().unwrap_or("unknown");
        let status = agent["status"].as_str().unwrap_or("unknown");
        gaps.push(json!({
            "kind":"agent_recorded_no_coverage", "agent_name":name,
            "detail":format!("{name} ran (status: {status}) without recording any coverage. Whatever it examined is absent from this record.")
        }));
    }
    Ok(gaps)
}

pub fn document(input: &Value) -> Result<Value> {
    let run = &input["run"];
    let agents = input["agents"].as_array().ok_or("expected agents array")?;
    let entries = input["entries"]
        .as_array()
        .ok_or("expected entries array")?;
    let gaps = report_gaps(input, agents, entries)?;
    let findings = input["findings"].as_u64().ok_or("expected finding count")?;
    let skills: BTreeSet<_> = agents
        .iter()
        .flat_map(|a| a["skills"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(skill_leaf)
        .collect();
    let mut counts = [0usize; 5];
    let mut ledger = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut row = json!({"source":"agent_reported","outcome_label":""});
        for (src, key) in [
            ("surface", "surface"),
            ("risk_area", "risk_area"),
            ("outcome", "outcome"),
            ("evidence", "evidence"),
            ("agent_name", "recorded_by"),
            ("created_at", "recorded_at"),
            ("updated_at", "updated_at"),
        ] {
            row[key] = entry.get(src).cloned().unwrap_or_else(|| json!(""));
        }
        if let Some(i) = LABELS.iter().position(|(key, _)| row["outcome"] == *key) {
            counts[i] += 1;
            row["outcome_label"] = json!(LABELS[i].1);
        }
        row["previous_outcomes"] = Value::Array(
            entry["history"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|v| v.is_object())
                .map(|v| json!(v["outcome"].as_str().unwrap_or_default()))
                .collect(),
        );
        ledger.push(row);
    }
    let outcomes = outcomes(counts);
    let mut result = json!({"schema_version":1,"generated_at":crate::render::timestamp(time::OffsetDateTime::now_utc())?,
        "run_id":run["run_id"],"run_name":run["run_name"],
        "scope":{"targets":run["targets_info"].as_array().map(Vec::as_slice).unwrap_or_default(),"scan_mode":run["scan_mode"],"scope_mode":run["scope_mode"],"diff_scope":run["diff_scope"],"instruction":run["instruction"].as_str().unwrap_or_default()},
        "summary":{"surfaces_reviewed":ledger.len(),"outcomes":outcomes,"findings_filed":findings,"gaps":gaps.len()},
        "machine_observed":{"agents":agents,"skills_exercised":skills,"findings_filed":findings,"source":"runtime"},
        "completeness":completeness(run,agents,&input["exit_reason"]),"gaps":gaps});
    result["entries"] = Value::Array(ledger);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_and_saved_reports_agree_on_unrecorded_classes() -> Result<()> {
        let input = json!({
            "agents":[{"agent_id":"one","agent_name":"Reviewer","skills":["group/IDOR","new_skill","other"]}],
            "entries":[{"agent_id":"one","outcome":"needs_follow_up","risk_area":"BOLA","surface":"Example"}],
            "risk_skills":["idor","new_skill"],"findings":0
        });
        let live = summary(&input)?;
        let saved = document(&input)?;
        assert_eq!(live["coverage_outcomes"], saved["summary"]["outcomes"]);
        assert_eq!(
            live["unresolved_surfaces"],
            json!([{"risk_area":"BOLA","surface":"Example"}])
        );
        assert_eq!(live["coverage_gaps"].as_array().unwrap().len(), 1);
        let gap = saved["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["kind"] == "unrecorded_risk_class")
            .unwrap();
        assert_eq!(gap["risk_area"], "new skill");
        assert_eq!(live["coverage_gaps"][0], gap["detail"]);
        assert!(summary(&json!({"entries":[]}))?["coverage_warning"].is_string());
        Ok(())
    }

    #[test]
    fn saved_vocabulary_matches_ledger_language_and_ignores_tooling() -> Result<()> {
        let catalog = json!({
            "idor":["idor","object level authorization"],
            "sql_injection":["sql injection","sqli"],
            "path_traversal_lfi_rfi":["path traversal","directory traversal"],
            "new_class":["new_class"]
        });
        for (skills, area, surface, expected) in [
            (
                json!(["idor", "sql_injection"]),
                "object-level authorization",
                "",
                vec!["sql injection"],
            ),
            (json!(["sql_injection"]), "SQL injection", "", vec![]),
            (
                json!(["category/ IDOR "]),
                "object-level authorization",
                "",
                vec![],
            ),
            (
                json!(["idor", "caido"]),
                "object-level authorization",
                "",
                vec![],
            ),
            (
                json!(["path_traversal_lfi_rfi"]),
                "Path Traversal / Directory Traversal",
                "",
                vec![],
            ),
            (json!(["new_class"]), "new", "Class", vec![]),
            (json!(["sql_injection"]), "", "SQLi", vec![]),
        ] {
            let doc = document(&json!({"risk_phrasings":catalog,"findings":0,
                "agents":[{"agent_id":"one","agent_name":"Reviewer","skills":skills}],
                "entries":[{"agent_id":"one","risk_area":area,"surface":surface}]}))?;
            let gaps = doc["gaps"].as_array().unwrap();
            assert!(gaps.iter().all(|g| g["kind"] == "unrecorded_risk_class"));
            assert_eq!(
                gaps.iter()
                    .map(|g| g["risk_area"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn preserves_provenance_and_caveats() -> Result<()> {
        let mut input = json!({"run":{"status":"completed"},"findings":0,"agents":[{"agent_name":"Reviewer","skills":["catalog/Review","review"],"status":"completed"}],"entries":[{"outcome":"no_issue_found","history":[{"outcome":"needs_follow_up"}],"agent_name":"Reviewer"}],"gaps":[]});
        let doc = document(&input)?;
        assert_eq!(doc["summary"]["outcomes"], json!({"no_issue_found":1}));
        assert_eq!(
            doc["entries"][0]["previous_outcomes"],
            json!(["needs_follow_up"])
        );
        assert_eq!(doc["entries"][0]["source"], "agent_reported");
        assert_eq!(
            doc["machine_observed"]["skills_exercised"],
            json!(["review"])
        );
        assert_eq!(doc["machine_observed"]["source"], "runtime");
        assert_eq!(doc["completeness"]["complete"], true);
        input["run"]["status"] = json!("failed");
        input["agents"][0]["status"] = json!("crashed");
        input["exit_reason"] = json!("budget_exhausted");
        let status = &document(&input)?["completeness"];
        assert_eq!(status["complete"], false);
        assert_eq!(status["caveats"].as_array().unwrap().len(), 3);
        Ok(())
    }

    #[test]
    fn open_items_precede_skill_and_missing_record_gaps() -> Result<()> {
        let mut input = json!({
            "agents":[{"agent_id":"root","is_root":true,"agent_name":"Root Agent"},
                {"agent_id":"1","agent_name":"Reviewer"},{"agent_id":"2","agent_name":"Second","status":"completed"}],
            "entries":[{"agent_id":1,"outcome":"needs_follow_up","evidence":"Awaiting confirmation.","surface":"account","risk_area":"access"},
                {"agent_id":"1","outcome":"needs_follow_up","evidence":""}],
            "skill_gaps":[{"kind":"skill"}],"findings":0
        });
        let doc = document(&input)?;
        assert_eq!(doc["summary"]["gaps"], 4);
        assert_eq!(
            doc["gaps"][0],
            json!({"kind":"needs_follow_up","detail":"Awaiting confirmation.","surface":"account","risk_area":"access"})
        );
        assert_eq!(
            doc["gaps"][1]["detail"],
            "Left open without a stated reason."
        );
        assert_eq!(doc["gaps"][2]["kind"], "skill");
        assert_eq!(doc["gaps"][3]["kind"], "agent_recorded_no_coverage");
        assert_eq!(doc["gaps"][3]["agent_name"], "Second");
        input["agents"].as_array_mut().unwrap().pop();
        input["skill_gaps"] = json!([]);
        input["entries"] = json!([{"agent_id":"1","outcome":"reported"}]);
        assert_eq!(document(&input)?["gaps"], json!([]));
        input["agents"].as_array_mut().unwrap().pop();
        input["entries"] = json!([]);
        assert_eq!(document(&input)?["gaps"][0]["agent_name"], "Root Agent");
        Ok(())
    }

    #[test]
    fn completed_and_partial_records_explain_their_status() -> Result<()> {
        let mut input = json!({"run":{"status":"completed"},"findings":0,"exit_reason":"finished_by_tool",
            "agents":[{"agent_name":"Reviewer","status":"completed","agent_id":"1"}],
            "entries":[{"agent_name":"Reviewer","agent_id":"1","outcome":"no_issue_found"}],"skill_gaps":[]});
        let doc = document(&input)?;
        assert_eq!(doc["summary"]["surfaces_reviewed"], 1);
        assert_eq!(doc["entries"][0]["outcome_label"], "No issue identified");
        assert_eq!(doc["entries"][0]["recorded_by"], "Reviewer");
        assert_eq!(doc["completeness"]["caveats"], json!([]));
        for (pointer, value, expected) in [
            ("/exit_reason", "budget_exhausted", "budget_exhausted"),
            ("/agents/0/status", "crashed", "Reviewer"),
            ("/run/status", "failed", "failed"),
        ] {
            let field = input.pointer_mut(pointer).unwrap();
            let old = field.take();
            *field = json!(value);
            let status = &document(&input)?["completeness"];
            assert_eq!(status["complete"], false);
            assert!(status["caveats"][0].as_str().unwrap().contains(expected));
            *input.pointer_mut(pointer).unwrap() = old;
        }
        Ok(())
    }
}
