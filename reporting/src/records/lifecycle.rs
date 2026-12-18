//! Persisted report transitions. The host supplies the wall clock and retains
//! runtime handles. Return patches so unrelated run fields stay untouched.
use crate::render;
use serde::Deserialize;
use serde_json::{json, Value};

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
    UsageDeadline {
        started_ns: u64,
        finished_ns: u64,
    },
    Close {
        current: Option<String>,
        status: Option<String>,
        complete: bool,
        end_time: Option<String>,
        now: String,
    },
    Finalize {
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
            Self::UsageDeadline {
                started_ns,
                finished_ns,
            } => {
                // Allow at most one usage-only publication per five seconds.
                // Expensive publications get twenty times their full wall time
                // off, including host serialization, queueing and disk writes.
                let elapsed = finished_ns.saturating_sub(started_ns);
                let interval = elapsed.saturating_mul(20).max(5_000_000_000);
                json!({"deadline_ns":finished_ns.saturating_add(interval)})
            }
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
                sections: [summary, method, analysis, recommendations],
            } => {
                let results = json!({"scan_completed":true,"success":true,
                    "executive_summary":summary.trim(),"methodology":method.trim(),
                    "technical_analysis":analysis.trim(),"recommendations":recommendations.trim()});
                json!({"markdown":render::sections(&results),"results":results})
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
    fn usage_deadline_is_measured_from_completion_and_widens_for_slow_saves() {
        let deadline = |started_ns, finished_ns| {
            Change::UsageDeadline {
                started_ns,
                finished_ns,
            }
            .patch()["deadline_ns"]
                .as_u64()
                .unwrap()
        };
        let start = 3_000_000_000;
        for (elapsed, interval) in [
            (0, 5_000_000_000),
            (250_000_000, 5_000_000_000),
            (250_000_001, 5_000_000_020),
            (60_000_000_000, 1_200_000_000_000),
        ] {
            let end = start + elapsed;
            assert_eq!(deadline(start, end), end + interval);
        }
        assert_eq!(deadline(start, 1), 5_000_000_001);
        assert_eq!(deadline(0, u64::MAX), u64::MAX);
        assert_eq!(deadline(u64::MAX, u64::MAX), u64::MAX);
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
            sections: ["  Résumé\n", " Method ", "\nAnalysis", "  Recommendation "]
                .map(String::from),
        }
        .patch();
        let results = doc["results"].clone();
        assert_eq!(
            results,
            json!({"executive_summary":"Résumé","methodology":"Method","technical_analysis":"Analysis","recommendations":"Recommendation","success":true,"scan_completed":true})
        );
        assert!(doc["markdown"]
            .as_str()
            .unwrap()
            .starts_with("# Executive Summary\n\nRésumé\n"));
        let fixture = super::super::tests::Fixture::new();
        let file = fixture.0.join("run.json");
        std::fs::write(&file, json!({"scan_results":results}).to_string()).unwrap();
        let restored: Value = serde_json::from_str(
            super::super::snapshot(&file)
                .unwrap()
                .split_once('\t')
                .unwrap()
                .1,
        )
        .unwrap();
        assert_eq!(restored["markdown"], doc["markdown"]);
    }
}
