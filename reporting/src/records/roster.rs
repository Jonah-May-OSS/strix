//! Project public connection fields and detect withdrawal history during
//! record validation. Leave unrelated JSON values byte-for-byte intact.
use serde::Deserialize;
use serde_json::{value::RawValue, Value};
use std::{borrow::Cow, fs, io, path::Path};
use strix_viewer::roster;

#[derive(Deserialize)]
struct Fields<'a> {
    #[serde(borrow)]
    mcp_connections: Option<&'a RawValue>,
    #[serde(borrow)]
    mcp_connection_status: Option<&'a RawValue>,
    #[serde(borrow)]
    deleted_vulnerability_reports: Option<&'a RawValue>,
}

pub(super) struct Record<'a> {
    pub text: Cow<'a, str>,
    pub has_withdrawals: bool,
}

pub(super) fn filter(mut record: Cow<'_, str>) -> serde_json::Result<Record<'_>> {
    let fields: Fields = serde_json::from_str(&record)?;
    // Check only the shape of historical rows. Do not deserialize their text
    // or numbers just to decide whether empty indexes need republishing.
    let has_withdrawals = match fields.deleted_vulnerability_reports {
        Some(rows) if rows.get().starts_with('[') => {
            serde_json::from_str::<Vec<&RawValue>>(rows.get())?
                .iter()
                .any(|row| row.get().starts_with('{'))
        }
        _ => false,
    };
    let mut edits = Vec::new();
    for (raw, normalize) in [
        (fields.mcp_connections, roster::names as fn(&Value) -> Value),
        (fields.mcp_connection_status, roster::status),
    ] {
        let Some(raw) = raw else { continue };
        let text = raw.get();
        let original = serde_json::from_str(text)?;
        let clean = normalize(&original).to_string();
        if text != clean {
            // RawValue borrows this exact JSON value from the source slice.
            let start = text.as_ptr() as usize - record.as_ptr() as usize;
            edits.push((start..start + text.len(), clean));
        }
    }
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    for (range, value) in edits {
        record.to_mut().replace_range(range, &value);
    }
    Ok(Record {
        text: record,
        has_withdrawals,
    })
}

// Only the private writer reads the saved roster. Never echo the complete
// coordinator document or include its other metadata in a public report.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Graph {
    statuses: Value,
    names: Value,
    metadata: Value,
    parent_of: Value,
}

fn load_agents(run_file: &Path) -> io::Result<Vec<Value>> {
    use serde_json::json;
    let dir = run_file.with_file_name(".state");
    if !dir.symlink_metadata()?.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let file = dir.join("agents.json");
    if !file.symlink_metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let text = fs::read_to_string(file)?;
    if !text.trim_start().starts_with('{') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let graph: Graph = serde_json::from_str(&text)?;
    let mut agents = Vec::new();
    let mut parentless = Vec::new();
    for (id, status) in graph.statuses.as_object().into_iter().flatten() {
        let Some(status) = status.as_str() else {
            continue;
        };
        let name = graph.names[id]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(id);
        let meta = &graph.metadata[id];
        let task = meta["task"].as_str().unwrap_or_default();
        let skills: Vec<_> = meta["skills"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if graph.parent_of[id].as_str().is_none_or(str::is_empty) {
            parentless.push(agents.len());
        }
        agents.push(
            json!({"agent_id":id,"agent_name":name,"status":status,"task":task,
            "skills":skills,"is_root":false}),
        );
    }
    // Missing parent links must never exempt the entire roster.
    if let [root] = parentless.as_slice() {
        agents[*root]["is_root"] = json!(true);
    }
    agents.sort_by(|a, b| a["agent_name"].as_str().cmp(&b["agent_name"].as_str()));
    Ok(agents)
}

pub(super) fn agents(run_file: &Path) -> io::Result<Vec<Value>> {
    match load_agents(run_file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{read, replace, tests::Fixture};
    use serde_json::json;
    use std::fs;

    #[test]
    fn redact_only_top_level_fields_without_rounding_the_rest() -> crate::Result<()> {
        let source = r#"{"note":"内","mcp_connection_status":[{"name":"legacy","tool_count":3,"auth":"secret","name":"ok"}],"number":18446744073709551619,"nested":{"mcp_connections":["unchanged"]},"mcp_\u0063onnections":["sample",{"key":"secret"}],"amount":1.00e-5}"#;
        let root = Fixture::new();
        let file = root.0.join("run.json");
        fs::write(&file, source)?;
        let restored = read(&file)?;
        assert_eq!(fs::read_to_string(&file)?, source);
        replace(&file, source)?;
        for data in [restored, fs::read_to_string(&file)?] {
            assert!(!data.contains("secret"));
            assert!(data.contains("18446744073709551619"));
            assert!(data.contains("1.00e-5"));
            let run: Value = serde_json::from_str(&data)?;
            assert_eq!(run["mcp_connections"], json!(["sample"]));
            assert_eq!(run["nested"]["mcp_connections"], json!(["unchanged"]));
            assert_eq!(
                run["mcp_connection_status"],
                json!([{"name":"ok","tool_count":3,"dead":false}])
            );
        }
        Ok(())
    }

    #[test]
    fn only_recorded_withdrawals_trigger_empty_index_publication() -> crate::Result<()> {
        for (history, expected) in [
            ("null", false),
            ("{}", false),
            ("[]", false),
            ("[false,null,1]", false),
            (
                r#"[null, {"id":"vuln-0001","custom":1234567890123456789012345}]"#,
                true,
            ),
        ] {
            let text = format!(r#"{{"deleted_vulnerability_reports":{history}}}"#);
            let record = filter(text.as_str().into())?;
            assert_eq!(record.has_withdrawals, expected);
            assert!(matches!(record.text, Cow::Borrowed(_)));
        }
        Ok(())
    }

    #[test]
    fn untouched_records_stay_borrowed_and_duplicate_rosters_are_rejected() {
        let original = r#"{"mcp_connections":["one"],"mcp_connection_status":[],"id":12}"#;
        assert!(matches!(
            filter(original.into()).unwrap().text,
            Cow::Borrowed(_)
        ));
        let duplicate = r#"{"mcp_connections":["x"],"mcp_connections":["y"]}"#;
        assert!(filter(duplicate.into()).is_err());
    }

    #[test]
    fn missing_or_bad_snapshots_do_not_prevent_publication() -> crate::Result<()> {
        let root = Fixture::new();
        let run = root.0.join("run.json");
        assert!(agents(&run)?.is_empty());
        let dir = root.0.join(".state");
        fs::create_dir(&dir)?;
        assert!(agents(&run)?.is_empty());
        for invalid in ["{bad", "null", "[]"] {
            fs::write(dir.join("agents.json"), invalid)?;
            assert!(agents(&run).is_err());
        }
        Ok(())
    }

    #[test]
    fn saved_roster_only_projects_public_fields_of_recorded_agents() -> crate::Result<()> {
        let root = Fixture::new();
        let dir = root.0.join(".state");
        fs::create_dir(&dir)?;
        let data = json!({"statuses":{"one":"completed"},"names":{"one":"Reviewer","other":"private"},
            "metadata":{"one":{"task":"Review","skills":["sample",{"secret":"private"}],"notes":"private"}},
            "parent_of":{"one":"root"},"messages":["private"]});
        fs::write(dir.join("agents.json"), data.to_string())?;
        let body = agents(&root.0.join("run.json"))?;
        assert_eq!(
            body,
            vec![
                json!({"agent_id":"one","agent_name":"Reviewer","status":"completed",
            "skills":["sample"],"task":"Review","is_root":false})
            ]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn saved_roster_rejects_redirected_files_and_directories() -> crate::Result<()> {
        use std::os::unix::fs::symlink;
        let root = Fixture::new();
        let run = root.0.join("run.json");
        let dir = root.0.join(".state");
        let other = root.0.join("other");
        fs::create_dir(&other)?;
        fs::write(
            other.join("agents.json"),
            r#"{"statuses":{"one":"completed"}}"#,
        )?;
        symlink(&other, &dir)?;
        assert!(agents(&run).is_err());
        fs::remove_file(&dir)?;
        fs::create_dir(&dir)?;
        symlink(other.join("agents.json"), dir.join("agents.json"))?;
        assert!(agents(&run).is_err());
        Ok(())
    }
}
