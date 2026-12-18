//! Persisted report transitions. The host supplies the monotonic clock and retains
//! runtime handles. Return patches so unrelated run fields stay untouched.
use crate::render;
use serde::Deserialize;
use serde_json::{json, Value};

fn utc_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{}T{:02}:{:02}:{:02}.{:06}+00:00",
        now.date(),
        now.hour(),
        now.minute(),
        now.second(),
        now.microsecond()
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Initial {
    run_name: Option<String>,
    auth_mode: String,
}

impl Initial {
    fn base(self) -> crate::Result<Value> {
        let id = match self.run_name.as_deref().filter(|s| !s.is_empty()) {
            Some(name) => name.to_owned(),
            None => {
                let mut bytes = [0; 4];
                getrandom::fill(&mut bytes).map_err(|_| "no run identifier entropy")?;
                format!("run-{:08x}", u32::from_le_bytes(bytes))
            }
        };
        Ok(
            json!({"run_id":id, "run_name":self.run_name,"start_time":utc_now(),"end_time":null,
            "status":"running","auth_mode":self.auth_mode,"targets_info":[]}),
        )
    }

    pub(super) fn record(self) -> crate::Result<Value> {
        let mut record = self.base()?;
        record["llm_usage"] = crate::usage::ledger::empty_record()?;
        Ok(record)
    }
}

/// The initial on-disk record predates SDK accounting. Keep nested numbers
/// verbatim and never merge arbitrary CLI flags into the public document.
pub(super) fn prepare(header: &str, options: &str) -> crate::Result<String> {
    use serde_json::value::{to_raw_value, RawValue};
    use std::collections::BTreeMap;

    let initial: Initial = serde_json::from_str(header)?;
    let mut record = BTreeMap::new();
    for (key, value) in initial.base()?.as_object().ok_or("invalid record header")? {
        record.insert(key.clone(), to_raw_value(value)?);
    }
    let mut fields: BTreeMap<String, Box<RawValue>> = serde_json::from_str(options)?;
    for key in [
        "targets_info",
        "scan_mode",
        "instruction",
        "non_interactive",
        "scope_mode",
        "diff_base",
    ] {
        record.insert(
            key.to_owned(),
            fields.remove(key).ok_or_else(|| format!("missing {key}"))?,
        );
    }
    for (key, fallback) in [
        ("user_instruction", Value::Null),
        ("local_sources", json!([])),
        ("workspace_files", json!([])),
        ("workspace_mount", Value::Null),
        ("diff_scope", json!({"active":false})),
    ] {
        record.insert(
            key.to_owned(),
            match fields.remove(key) {
                Some(value) => value,
                None => to_raw_value(&fallback)?,
            },
        );
    }
    if !fields.is_empty() {
        return Err("unexpected run metadata".into());
    }
    Ok(serde_json::to_string(&record)?)
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Change {
    Begin,
    ConnectionNames {
        previous: Value,
        rows: Value,
    },
    ConnectionStatus {
        previous: Value,
        rows: Value,
    },
    Close {
        current: Option<String>,
        status: Option<String>,
        complete: bool,
        end_time: Option<String>,
        #[serde(default = "utc_now")]
        now: String,
    },
    Finalize {
        #[serde(default = "utc_now")]
        now: String,
        sections: [String; 4],
    },
}

fn connection_patch(field: &str, previous: Value, rows: Value) -> Value {
    if previous == rows {
        json!({})
    } else {
        json!({(field): rows})
    }
}

impl Change {
    pub(super) fn patch(self) -> Value {
        match self {
            // Supply a projection, so the host never serializes the entire
            // configuration or sends unrelated private fields to the worker.
            Self::Begin => json!({
                "remove":["scan_results"],
                "set":{"status":"running","end_time":null},
                "fields":{
                    "targets_info":["targets",[]],
                    "instruction":["user_instructions",""],
                    "scan_mode":["scan_mode","deep"],
                    "diff_scope":["diff_scope",{"active":false}],
                    "non_interactive":["non_interactive",false],
                    "local_sources":["local_sources",[]],
                    "scope_mode":["scope_mode","auto"],
                    "diff_base":["diff_base",null],
                    "skills":["skills",[]]
                }
            }),
            Self::ConnectionNames { previous, rows } => connection_patch(
                "mcp_connections",
                previous,
                strix_viewer::roster::names(&rows),
            ),
            Self::ConnectionStatus { previous, rows } => connection_patch(
                "mcp_connection_status",
                previous,
                strix_viewer::roster::status(&rows),
            ),
            Self::Close {
                current,
                status,
                complete,
                end_time,
                now,
            } => {
                if complete {
                    return json!({"status":"completed","end_time":now});
                }
                let Some(requested) = status.filter(|s| !s.is_empty()) else {
                    return json!({});
                };
                let status = match current.as_deref() {
                    Some("completed") => return json!({}),
                    Some(previous @ ("failed" | "interrupted")) if requested == "stopped" => {
                        previous
                    }
                    _ => &requested,
                };
                json!({"status":status,"end_time":end_time.unwrap_or(now)})
            }
            Self::Finalize {
                now,
                sections: [summary, method, analysis, recommendations],
            } => {
                let results = json!({"scan_completed":true,"success":true,
                    "executive_summary":summary.trim(),"methodology":method.trim(),
                    "technical_analysis":analysis.trim(),"recommendations":recommendations.trim()});
                json!({"markdown":render::sections(&results),
                    "record":{"scan_results":results,"end_time":now,"status":"completed"}})
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn begin_resets_terminal_metadata_and_selects_only_report_fields() {
        let plan = Change::Begin.patch();
        assert_eq!(plan["remove"], json!(["scan_results"]));
        assert_eq!(plan["set"], json!({"status":"running","end_time":null}));
        assert_eq!(
            plan["fields"]["instruction"],
            json!(["user_instructions", ""])
        );
        assert_eq!(plan["fields"]["targets_info"], json!(["targets", []]));
        assert_eq!(
            plan["fields"]["diff_scope"],
            json!(["diff_scope",{"active":false}])
        );
        assert_eq!(plan["fields"].as_object().unwrap().len(), 9);
    }

    #[test]
    fn connection_changes_only_publish_new_public_values() {
        let previous = json!([{"name":"local_fs","provider":null,"tool_count":3,"dead":false}]);
        let mut rows = previous.clone();
        rows[0]["token"] = json!("private");
        let update = |rows| {
            Change::ConnectionStatus {
                previous: previous.clone(),
                rows,
            }
            .patch()
        };
        assert_eq!(update(rows.clone()), json!({}));
        rows[0]["dead"] = json!(true);
        let mut expected = previous.clone();
        expected[0]["dead"] = json!(true);
        assert_eq!(update(rows), json!({"mcp_connection_status":expected}));
        assert_eq!(update(json!([])), json!({"mcp_connection_status":[]}));
        let names = |previous| {
            Change::ConnectionNames {
                previous,
                rows: json!([" x ", ""]),
            }
            .patch()
        };
        assert_eq!(names(Value::Null), json!({"mcp_connections":["x"]}));
        assert_eq!(names(json!(["x"])), json!({}));
    }

    #[test]
    fn cleanup_preserves_terminal_states_and_first_timestamp() {
        let close = |current: &str, status: &str, complete, end: Option<&str>| {
            Change::Close {
                current: Some(current.into()),
                status: Some(status.into()),
                complete,
                end_time: end.map(String::from),
                now: "now".into(),
            }
            .patch()
        };
        for status in ["interrupted", "failed"] {
            assert_eq!(
                close(status, "stopped", false, Some("then")),
                json!({"status":status,"end_time":"then"})
            );
        }
        assert_eq!(close("completed", "failed", false, None), json!({}));
        assert_eq!(close("running", "", false, None), json!({}));
        assert_eq!(
            close("running", "failed", false, None),
            json!({"status":"failed","end_time":"now"})
        );
        assert_eq!(
            close("failed", "stopped", true, Some("then")),
            json!({"status":"completed","end_time":"now"})
        );
    }
    #[test]
    fn persisted_sections_match_restored_markdown() {
        let doc = Change::Finalize {
            now: "now".into(),
            sections: ["  Résumé\n", " Method ", "\nAnalysis", "  Recommendation "]
                .map(String::from),
        }
        .patch();
        assert_eq!(doc["record"]["end_time"], "now");
        assert_eq!(doc["record"]["status"], "completed");
        let results = &doc["record"]["scan_results"];
        assert_eq!(
            *results,
            json!({"executive_summary":"Résumé","methodology":"Method","technical_analysis":"Analysis","recommendations":"Recommendation","success":true,"scan_completed":true})
        );
        assert!(doc["markdown"]
            .as_str()
            .unwrap()
            .starts_with("# Executive Summary\n\nRésumé\n"));
        let fixture = super::super::tests::Fixture::new();
        let file = fixture.0.join("run.json");
        std::fs::write(&file, doc["record"].to_string()).unwrap();
        let restored: Value =
            serde_json::from_str(&super::super::snapshot(&file).unwrap()).unwrap();
        assert_eq!(restored["markdown"], doc["markdown"]);
    }

    #[test]
    fn initial_record_has_canonical_empty_billing_and_utc_time() -> crate::Result<()> {
        use time::format_description::well_known::Rfc3339;
        for name in [None, Some(""), Some("sample")] {
            let record = Initial {
                run_name: name.map(str::to_owned),
                auth_mode: "subscription".into(),
            }
            .record()?;
            assert_eq!(record["run_name"], json!(name));
            if name == Some("sample") {
                assert_eq!(record["run_id"], "sample");
            } else {
                let id = record["run_id"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("run-")
                    .unwrap();
                assert_eq!(id.len(), 8);
                assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
            }
            assert_eq!(record["status"], "running");
            assert_eq!(record["auth_mode"], "subscription");
            assert_eq!(record["targets_info"], json!([]));
            assert!(record["end_time"].is_null());
            let start =
                time::OffsetDateTime::parse(record["start_time"].as_str().unwrap(), &Rfc3339)?;
            assert!(start.offset().is_utc());
            let mut output = Vec::new();
            crate::usage::ledger::Worker::default().reply(
                "{\"id\":\"test\",\"offset\":0,\"mode\":\"record\",\"subscription\":true}\t",
                &mut output,
            )?;
            assert_eq!(
                record["llm_usage"],
                serde_json::from_slice::<Value>(&output)?
            );
        }
        Ok(())
    }

    #[test]
    fn prepared_record_defaults_and_raw_metadata() -> crate::Result<()> {
        let header = r#"{"run_name":"example","auth_mode":"metered"}"#;
        let fields = r#"{"targets_info":[{"n":184467440737095516170}],"scan_mode":"quick","instruction":"full","non_interactive":true,"scope_mode":"auto","diff_base":null}"#;
        let text = prepare(header, fields)?;
        assert!(text.contains("184467440737095516170"));
        let row: Value = serde_json::from_str(&text)?;
        assert_eq!(row["run_name"], row["run_id"]);
        assert_eq!(row["run_id"], "example");
        assert_eq!(row["status"], "running");
        assert_eq!(row["auth_mode"], "metered");
        assert_eq!(row["diff_scope"], json!({"active":false}));
        assert_eq!(row["local_sources"], json!([]));
        assert_eq!(row["workspace_files"], json!([]));
        assert!(row.get("llm_usage").is_none());
        assert_eq!(row.get("workspace_mount"), Some(&Value::Null));
        assert_eq!(row.get("user_instruction"), Some(&Value::Null));
        assert!(prepare(header, "{}").is_err());
        let mut extra: Value = serde_json::from_str(fields)?;
        extra["status"] = json!("completed");
        assert!(prepare(header, &extra.to_string()).is_err());
        Ok(())
    }
}
