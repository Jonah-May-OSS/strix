//! Format a supplied coverage snapshot for offline review.
use crate::Result;
use serde_json::{json, Value};
use std::collections::BTreeSet;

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

pub fn document(input: &Value) -> Result<Value> {
    let run = &input["run"];
    let agents = input["agents"].as_array().ok_or("expected agents array")?;
    let entries = input["entries"]
        .as_array()
        .ok_or("expected entries array")?;
    let gaps = input["gaps"].as_array().ok_or("expected gaps array")?;
    let findings = input["findings"].as_u64().ok_or("expected finding count")?;
    let skills: BTreeSet<_> = agents
        .iter()
        .flat_map(|a| a["skills"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| s.rsplit('/').next().unwrap().trim().to_lowercase())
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
    let mut outcomes = json!({});
    for ((key, _), count) in LABELS.into_iter().zip(counts) {
        if count > 0 {
            outcomes[key] = json!(count);
        }
    }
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
}
