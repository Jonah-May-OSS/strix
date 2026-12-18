//! Fixed vocabulary for the local viewer. A syntactically valid identifier
//! may still be private, so only accept values emitted by the bundled UI.
use serde_json::{json, Value};

type Field = (&'static str, &'static [&'static str]);
const CTA: &[Field] = &[
    (
        "cta",
        &[
            "asm",
            "autofix",
            "book_demo",
            "email_report",
            "history_unlock",
            "integrations",
            "live_scan",
            "logo",
            "members",
            "overview_cloud",
            "pr_reviews",
            "run_in_cloud",
            "upgrade_book_demo",
            "upgrade_try_free",
            "upgrade_view_plans",
        ],
    ),
    (
        "surface",
        &[
            "agents",
            "empty_state",
            "finding_detail",
            "overview",
            "past_runs",
            "sidebar",
            "topbar",
        ],
    ),
];
const PURPOSE: &[Field] = &[("purpose", &["report", "verify"])];

pub(super) struct Interaction {
    pub(super) wire: &'static str,
    fields: &'static [Field],
}

const EVENTS: &[Interaction] = &[
    Interaction {
        wire: "viewer_cta_clicked",
        fields: CTA,
    },
    Interaction {
        wire: "viewer_email_submitted",
        fields: PURPOSE,
    },
    Interaction {
        wire: "viewer_email_verified",
        fields: PURPOSE,
    },
    Interaction {
        wire: "viewer_report_sent",
        fields: PURPOSE,
    },
    Interaction {
        wire: "viewer_work_email_required",
        fields: PURPOSE,
    },
    Interaction {
        wire: "viewer_agent_steered",
        fields: &[],
    },
];

impl Interaction {
    fn name(&self) -> &str {
        self.wire.trim_start_matches("viewer_")
    }

    pub(super) fn from_wire(wire: &str) -> Option<&'static Self> {
        EVENTS.iter().find(|e| e.wire == wire)
    }

    pub(super) fn standalone(body: &Value) -> Option<&'static Self> {
        let name = body["event"].as_str()?.trim();
        // The standalone host has no live controls.
        EVENTS
            .iter()
            .find(|e| e.name() == name && name != "agent_steered")
    }

    pub(super) fn project(&self, input: &Value, out: &mut Value) {
        for &(key, allowed) in self.fields {
            if let Some(value) = input[key]
                .as_str()
                .map(str::trim)
                .filter(|s| allowed.contains(s))
            {
                out[key] = json!(value);
            }
        }
    }
}

// Export only fixed choices. The embedded host can discard unrecognized
// values locally, before opening the analytics pipe.
pub(crate) fn browser_events() -> Value {
    let mut events = json!({});
    for event in EVENTS {
        let mut choices = json!({});
        for &(name, allowed) in event.fields {
            choices[name] = json!(allowed);
        }
        events[event.name()] = json!({"wire":event.wire,"fields":choices});
    }
    events
}
