//! Shared browser forms. The embedded host uses the same field list before
//! writing to a one-shot relay pipe. No form values enter the display worker.
use crate::relay::Action;
use serde_json::{json, Value};
use std::path::PathBuf;

pub(super) struct Form {
    kind: &'static str,
    // (field name, error when blank, optional character limit)
    fields: &'static [(&'static str, &'static str, Option<usize>)],
}

const FORMS: &[(&str, Form)] = &[
    (
        "/api/auth/otp/start",
        Form {
            kind: "start",
            fields: &[("email", "invalid_email", None)],
        },
    ),
    (
        "/api/auth/otp/verify",
        Form {
            kind: "verify",
            fields: &[
                ("email", "invalid_code", None),
                ("code", "invalid_code", None),
            ],
        },
    ),
    (
        "/api/feedback",
        Form {
            kind: "feedback",
            fields: &[
                ("email", "invalid_email", None),
                ("message", "invalid_message", Some(5000)),
            ],
        },
    ),
];

const ERRORS: &[(&str, u16)] = &[
    ("run_not_finished", 409),
    ("rate_limited", 429),
    ("invalid_email", 400),
    ("invalid_message", 400),
    ("work_email_required", 400),
    ("invalid_code", 403),
    ("forbidden", 403),
    ("reverify", 401),
    ("too_large", 413),
    ("pdf_generation_failed", 503),
    ("pdf_unavailable", 503),
    ("unavailable", 502),
    ("strict_tls_unavailable", 502),
];

pub(super) fn policy() -> Value {
    let mut forms = json!({});
    for (path, form) in FORMS {
        let names: Vec<_> = form.fields.iter().map(|field| field.0).collect();
        forms[*path] = json!({"kind":form.kind,"names":names});
    }
    let mut errors = json!({});
    for (code, status) in ERRORS {
        errors[*code] = json!(status);
    }
    json!({"forms":forms,"errors":errors})
}

pub(super) fn failure(code: &str) -> (&'static str, u16) {
    ERRORS
        .iter()
        .find(|(name, _)| *name == code)
        .copied()
        .unwrap_or(("unavailable", 502))
}

pub(super) fn lookup(path: &str) -> Option<&'static Form> {
    FORMS
        .iter()
        .find(|(name, _)| *name == path)
        .map(|(_, form)| form)
}

/// The private pipe contains only host-selected fields. Reject unknown keys
/// rather than letting a browser supply routing or verification settings.
pub(crate) fn embedded(body: Value) -> Result<Action, &'static str> {
    let kind = body["kind"].as_str().ok_or("unavailable")?;
    let (_, form) = FORMS
        .iter()
        .find(|(_, f)| f.kind == kind)
        .ok_or("unavailable")?;
    let mut keys = body.as_object().ok_or("unavailable")?.keys();
    if keys.any(|key| {
        key != "kind"
            && !(kind == "verify" && key == "auth_path")
            && !form.fields.iter().any(|field| field.0 == key)
    }) {
        return Err("unavailable");
    }
    let path = if kind == "verify" {
        PathBuf::from(
            body["auth_path"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or("unavailable")?,
        )
    } else {
        PathBuf::new()
    };
    form.action(&body, path)
}

impl Form {
    pub(super) fn action(&self, body: &Value, auth_path: PathBuf) -> Result<Action, &'static str> {
        let mut input = json!({"kind":self.kind});
        for &(key, error, limit) in self.fields {
            let text = body[key].as_str().unwrap_or_default().trim();
            if text.is_empty() {
                return Err(error);
            }
            input[key] = match limit {
                Some(n) => Value::String(text.chars().take(n).collect()),
                None => json!(text),
            };
        }
        if self.kind == "verify" {
            input["auth_path"] = json!(auth_path);
        }
        serde_json::from_value(input).map_err(|_| "unavailable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_blank_or_non_text_before_relay() {
        for (path, body, expected) in [
            ("/api/auth/otp/start", json!({"email":42}), "invalid_email"),
            (
                "/api/auth/otp/verify",
                json!({"email":"x","code":"  "}),
                "invalid_code",
            ),
            (
                "/api/auth/otp/verify",
                json!({"code":"123"}),
                "invalid_code",
            ),
            (
                "/api/feedback",
                json!({"email":"x","message":[]}),
                "invalid_message",
            ),
            ("/api/feedback", json!({}), "invalid_email"),
        ] {
            assert_eq!(
                lookup(path).unwrap().action(&body, PathBuf::new()).err(),
                Some(expected)
            );
        }
        assert!(lookup("/unlisted").is_none());
    }

    #[test]
    fn fields_are_scoped_and_verification_uses_only_host_auth_path() {
        let body = json!({"email":" x ","code":" 123 ","message":"鍵".repeat(6000),"auth_path":"client","kind":"verify"});
        for (path, form) in FORMS {
            match form.action(&body, "host".into()).unwrap() {
                Action::Start { email } => {
                    assert_eq!(*path, "/api/auth/otp/start");
                    assert_eq!(email, "x");
                }
                Action::Verify {
                    email,
                    code,
                    auth_path,
                } => {
                    assert_eq!(*path, "/api/auth/otp/verify");
                    assert_eq!(email, "x");
                    assert_eq!(code, "123");
                    assert_eq!(auth_path, PathBuf::from("host"));
                }
                Action::Feedback { email, message } => {
                    assert_eq!(*path, "/api/feedback");
                    assert_eq!(email, "x");
                    assert_eq!(message, "鍵".repeat(5000));
                }
            }
        }
    }

    #[test]
    fn browser_errors_are_closed_and_match_host_policy() {
        let plan = policy();
        for &(name, code) in ERRORS {
            assert_eq!(failure(name), (name, code));
            assert_eq!(plan["errors"][name], code);
        }
        assert_eq!(failure("raw provider error"), ("unavailable", 502));
    }
}
