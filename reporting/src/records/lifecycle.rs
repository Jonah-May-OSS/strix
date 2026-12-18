//! Persisted report transitions. The host supplies the wall clock and retains
//! runtime handles. Return patches so unrelated run fields stay untouched.
use crate::render;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Change {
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
    Restore {
        results: Value,
    },
}

impl Change {
    pub(super) fn patch(self) -> Value {
        match self {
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
                Self::Restore { results }.patch()
            }
            Self::Restore { results } => {
                json!({"markdown":render::sections(&results),"results":results})
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert_eq!(Change::Restore { results }.patch(), doc);
    }
}
