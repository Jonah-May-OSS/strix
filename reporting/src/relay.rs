//! Private viewer bridge. Browser authorization stays in the host. Tokens stay in Rust.
use crate::{findings, pdf, tracker, viewer_auth, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, IsTerminal, Read},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    app_url: String,
    auth_path: PathBuf,
    strict: bool,
}

fn request(
    url: &str,
    strict: bool,
    body: &[u8],
    seconds: u64,
) -> Result<ureq::http::Response<ureq::Body>> {
    let client = ureq::Agent::config_builder()
        .tls_config(tracker::tls_config(strict).build())
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(seconds)))
        .build()
        .new_agent();
    Ok(client
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .send(body)?)
}

fn post(url: &str, strict: bool, body: &[u8]) -> Result<u16> {
    Ok(request(url, strict, body, 30)?.status().as_u16())
}

fn relay_base(app_url: &str) -> Result<&str> {
    let base = app_url.trim_end_matches('/');
    let origin = base.strip_prefix("https://").ok_or("HTTPS required")?;
    if origin.is_empty()
        || origin.starts_with('/')
        || origin.contains(['@', '?', '#', '\\'])
        || origin.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("invalid relay configuration".into());
    }
    Ok(base)
}

fn deliver(
    root: &Path,
    request: Request,
    send: impl FnOnce(&str, bool, &[u8]) -> Result<u16>,
) -> Result<Value> {
    let base = relay_base(&request.app_url)?;
    let path = root.join("run.json");
    if !path.symlink_metadata()?.is_file() {
        return Err("missing metadata".into());
    }
    let record: Value = serde_json::from_slice(&fs::read(path)?)?;
    if !strix_viewer::finished(&record) {
        return Ok(json!({"error":"run_not_finished"}));
    }
    let Some(token) = viewer_auth::delivery_token(&request.auth_path, base) else {
        return Ok(json!({"error":"reverify"}));
    };
    let name = record["run_name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| root.file_name()?.to_str())
        .ok_or("missing name")?;
    let file = format!(
        "strix-report-{}.pdf",
        name.replace(['/', '\\', '\r', '\n'], "_")
    );
    let target = record["targets_info"]
        .as_array()
        .and_then(|targets| {
            targets
                .iter()
                .find_map(|item| item["original"].as_str().filter(|x| !x.is_empty()))
        })
        .unwrap_or("unknown target");
    let mut key = [0; 24];
    getrandom::fill(&mut key).map_err(|_| "password generation failed")?;
    let password = URL_SAFE_NO_PAD.encode(key);
    let mut report = pdf::Report::new(root, password.clone())?;
    let mut de = serde_json::Deserializer::from_reader(findings(root, true)?);
    de.deserialize_seq(&mut report)?;
    de.end()?;
    let mut bytes = Vec::new();
    report.finish(&mut bytes)?;
    let payload = serde_json::to_vec(&json!({
        "token":token,"pdf_base64":STANDARD.encode(&bytes),
        "filename":file,"run_name":name,"target":target
    }))?;
    let url = format!("{base}/api/oss/report/send");
    let error = match send(&url, request.strict, &payload) {
        Ok(200) => return Ok(json!({"password":password,"filename":file})),
        Ok(401) => "reverify",
        Ok(403) => "forbidden",
        Ok(413) => "too_large",
        Ok(429) => "rate_limited",
        _ => "unavailable",
    };
    Ok(json!({"error":error}))
}

fn read_request<T: serde::de::DeserializeOwned>(limit: u64) -> Result<T> {
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err("private viewer pipes required".into());
    }
    let mut data = Vec::new();
    io::stdin().take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("oversized viewer request".into());
    }
    serde_json::from_slice(&data).map_err(|_| "invalid viewer request".into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ViewerRequest<T = Action> {
    app_url: String,
    strict: bool,
    action: T,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    Start {
        email: String,
    },
    Verify {
        email: String,
        code: String,
        auth_path: PathBuf,
    },
    Feedback {
        email: String,
        message: String,
    },
}

fn viewer_call(
    input: ViewerRequest,
    send: impl FnOnce(&str, bool, &[u8]) -> Result<(u16, Vec<u8>)>,
) -> Result<Value> {
    use Action::*;
    let base = relay_base(&input.app_url)?;
    let (route, payload) = match &input.action {
        Start { email } => ("otp/start", json!({"email":email})),
        Verify { email, code, .. } => ("otp/verify", json!({"email":email, "code":code})),
        Feedback { email, message } => ("feedback", json!({"email":email, "message":message})),
    };
    let url = format!("{base}/api/oss/{route}");
    let (status, bytes) = send(&url, input.strict, &serde_json::to_vec(&payload)?)?;
    let data: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    let error = match (input.action, status) {
        (Start { .. } | Feedback { .. }, 200) => return Ok(json!({"ok":true})),
        (
            Verify {
                email, auth_path, ..
            },
            200,
        ) => {
            return Ok(viewer_auth::save(&auth_path, base, &email, &data)
                .unwrap_or_else(|_| json!({"error":"unavailable"})));
        }
        (Verify { .. }, 403) => "invalid_code",
        (Start { .. } | Feedback { .. }, 429) => "rate_limited",
        (Start { .. }, 400) if data["error"] == "work_email_required" => "work_email_required",
        (Start { .. }, 400) => "invalid_email",
        (Feedback { .. }, 400) if data["error"] == "invalid_email" => "invalid_email",
        (Feedback { .. }, 400) => "invalid_message",
        _ => "unavailable",
    };
    Ok(json!({"error":error}))
}

fn embedded_call(input: ViewerRequest<Value>, send: impl FnOnce(ViewerRequest) -> Value) -> Value {
    match crate::viewer_launch::embedded(input.action) {
        Ok(action) => send(ViewerRequest {
            app_url: input.app_url,
            strict: input.strict,
            action,
        }),
        Err("unavailable") => json!({"error":"unavailable"}),
        Err(code) => json!({"invalid_form":code}),
    }
}

pub fn viewer() -> Result<()> {
    // Allow space for trusted settings around a bounded 64 KiB UTF-8 form.
    let reply = embedded_call(read_request(128 * 1024)?, submit);
    serde_json::to_writer(io::stdout().lock(), &reply)?;
    Ok(())
}

pub(super) fn contact(app_url: String, strict: bool, action: Action) -> Value {
    submit(ViewerRequest {
        app_url,
        strict,
        action,
    })
}

fn submit(input: ViewerRequest) -> Value {
    viewer_call(input, |url, strict, body| {
        let mut response = request(url, strict, body, 15)?;
        let status = response.status().as_u16();
        let bytes = response
            .body_mut()
            .with_config()
            .limit(65536)
            .read_to_vec()?;
        Ok((status, bytes))
    })
    .unwrap_or_else(|_| json!({"error":"unavailable"}))
}

pub(super) fn send_report(root: &Path, app_url: String, strict: bool, auth_path: PathBuf) -> Value {
    deliver(
        root,
        Request {
            app_url,
            strict,
            auth_path,
        },
        post,
    )
    .unwrap_or_else(|_| json!({"error":"pdf_generation_failed"}))
}

pub fn run(root: &Path) -> Result<()> {
    let request = read_request(65536)?;
    let response =
        deliver(root, request, post).unwrap_or_else(|_| json!({"error":"pdf_generation_failed"}));
    serde_json::to_writer(io::stdout().lock(), &response)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(action: Value) -> ViewerRequest {
        serde_json::from_value(
            json!({"app_url":"https://example.invalid/base/","strict":true,"action":action}),
        )
        .unwrap()
    }

    fn embedded_fixture(action: Value) -> ViewerRequest<Value> {
        ViewerRequest {
            app_url: "https://example.invalid".into(),
            strict: true,
            action,
        }
    }

    #[test]
    fn embedded_invalid_forms_never_contact_the_service() {
        for (action, expected) in [
            (json!({"kind":"start","email":[]}), "invalid_email"),
            (
                json!({"kind":"verify","auth_path":"host","email":"user","code":"  "}),
                "invalid_code",
            ),
            (
                json!({"kind":"feedback","email":"x","message":null}),
                "invalid_message",
            ),
        ] {
            let reply = embedded_call(embedded_fixture(action), |_| panic!("unexpected send"));
            assert_eq!(reply, json!({"invalid_form":expected}));
        }
        for action in [
            json!({"kind":"verify","email":"x","code":"123"}),
            json!({"kind":"feedback","email":"x","message":"hi","auth_path":"client"}),
            json!({"kind":"start","email":"x","url":"private"}),
            json!({"kind":"unknown"}),
            json!(null),
        ] {
            let reply = embedded_call(embedded_fixture(action), |_| panic!("unexpected send"));
            assert_eq!(reply, json!({"error":"unavailable"}));
        }
    }

    #[test]
    fn embedded_forms_are_normalized_before_one_delivery() {
        for (action, expected) in [
            (json!({"kind":"start","email":" x "}), json!({"email":"x"})),
            (
                json!({"kind":"verify","email":" x ","code":" 123 ","auth_path":"host"}),
                json!({"email":"x","code":"123"}),
            ),
            (
                json!({"kind":"feedback","email":" x ","message":"🔒".repeat(6000)}),
                json!({"email":"x","message":"🔒".repeat(5000)}),
            ),
        ] {
            let reply = embedded_call(embedded_fixture(action), |input| {
                viewer_call(input, |_, strict, body| {
                    assert!(strict);
                    assert_eq!(serde_json::from_slice::<Value>(body)?, expected);
                    Ok((403, vec![]))
                })
                .unwrap()
            });
            assert_eq!(
                reply["error"],
                if expected.get("code").is_some() {
                    "invalid_code"
                } else {
                    "unavailable"
                }
            );
        }
    }

    #[test]
    fn relay_routes_are_fixed_and_forward_only_expected_fields() {
        let email = "sample@example.invalid";
        let dir = std::env::temp_dir().join(format!("viewer-relay-{}", std::process::id()));
        let path = dir.join("viewer-auth.json");
        for (action, route, payload) in [
            (
                json!({"kind":"start","email":email}),
                "otp/start",
                json!({"email":email}),
            ),
            (
                json!({"kind":"verify","email":email,"code":"fixture","auth_path":path}),
                "otp/verify",
                json!({"email":email,"code":"fixture"}),
            ),
            (
                json!({"kind":"feedback","email":email,"message":"sample"}),
                "feedback",
                json!({"email":email,"message":"sample"}),
            ),
        ] {
            let reply = viewer_call(fixture(action), |url, strict, body| {
                assert!(strict);
                assert_eq!(url, format!("https://example.invalid/base/api/oss/{route}"));
                assert_eq!(serde_json::from_slice::<Value>(body)?, payload);
                Ok((
                    200,
                    br#"{"token":"sample","expires_at":"2099-01-01T00:00:00Z"}"#.to_vec(),
                ))
            })
            .unwrap();
            assert_eq!(reply["ok"], true);
            assert!(reply.get("record").is_none());
            if route == "otp/verify" {
                assert_eq!(reply, json!({"ok":true,"email":email}));
                assert_eq!(
                    viewer_auth::delivery_token(&path, "https://example.invalid/base").as_deref(),
                    Some("sample")
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn relay_maps_errors_without_echoing_response_text() {
        for (kind, status, reason, expected) in [
            ("start", 400, "work_email_required", "work_email_required"),
            ("start", 400, "other", "invalid_email"),
            ("start", 429, "other", "rate_limited"),
            ("verify", 403, "other", "invalid_code"),
            ("verify", 200, "other", "unavailable"),
            ("feedback", 429, "other", "rate_limited"),
            ("feedback", 400, "invalid_email", "invalid_email"),
            ("feedback", 400, "other", "invalid_message"),
            ("feedback", 307, "other", "unavailable"),
            ("start", 500, "other", "unavailable"),
        ] {
            let mut action = json!({"kind":kind,"email":"local@example.invalid"});
            if kind == "verify" {
                action["code"] = json!("fixture");
                action["auth_path"] = json!("invalid");
            }
            if kind == "feedback" {
                action["message"] = json!("fixture");
            }
            let reply = viewer_call(fixture(action), |_, _, _| {
                Ok((
                    status,
                    serde_json::to_vec(&json!({"error":reason,"detail":"private"}))?,
                ))
            })
            .unwrap();
            assert_eq!(reply, json!({"error":expected}));
        }
    }

    #[test]
    fn invalid_routes_and_insecure_bases_cannot_send() {
        let action = json!({"kind":"start","email":"fixture"});
        for base in [
            "http://example.invalid",
            "https://",
            "https://user@example.invalid",
            "https://example.invalid?x",
        ] {
            let mut input = fixture(action.clone());
            input.app_url = base.into();
            assert!(viewer_call(input, |_, _, _| panic!("unexpected request")).is_err());
        }
        for bad in [
            json!({"kind":"other","email":"fixture"}),
            json!({"kind":"start","email":"fixture","url":"other"}),
        ] {
            assert!(serde_json::from_value::<Action>(bad).is_err());
        }
    }

    #[test]
    fn legacy_delivery_rejects_invalid_saved_findings_before_sending() -> Result<()> {
        let root = std::env::temp_dir().join(format!("invalid-report-{}", std::process::id()));
        fs::create_dir(&root)?;
        let auth_path = root.join("viewer-auth.json");
        fs::write(
            &auth_path,
            serde_json::to_vec(&json!({
                "email":"example@example.invalid","token":"fixture",
                "verified_at":"2099-01-01T00:00:00Z","relay":"https://example.invalid"
            }))?,
        )?;
        fs::write(
            root.join("run.json"),
            r#"{"status":"completed","end_time":"now"}"#,
        )?;
        for invalid in ["[{}] trailing", "[", "null"] {
            fs::write(root.join("vulnerabilities.json"), invalid)?;
            let request = Request {
                app_url: "https://example.invalid".into(),
                auth_path: auth_path.clone(),
                strict: true,
            };
            assert!(deliver(&root, request, |_, _, _| panic!("unexpected relay call")).is_err());
        }
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn only_ciphertext_reaches_relay() {
        let root = std::env::temp_dir().join(format!("private-report-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let auth_path = root.join("viewer-auth.json");
        viewer_auth::save(
            &auth_path,
            "https://example.invalid",
            "sample@example.invalid",
            &json!({"token":"fixture","expires_at":"2099-01-01T00:00:00Z"}),
        )
        .unwrap();
        let request = || Request {
            app_url: "https://example.invalid/".into(),
            auth_path: auth_path.clone(),
            strict: true,
        };
        let record = root.join("run.json");
        fs::write(&record, r#"{"status":"running"}"#).unwrap();
        assert_eq!(
            deliver(&root, request(), |_, _, _| panic!()).unwrap()["error"],
            "run_not_finished"
        );
        fs::write(
            record,
            r#"{"status":"completed","run_name":"sample","end_time":"now"}"#,
        )
        .unwrap();
        let mut changed = request();
        changed.app_url = "https://other.invalid".into();
        assert_eq!(
            deliver(&root, changed, |_, _, _| panic!("relay mismatch")).unwrap()["error"],
            "reverify"
        );
        let source = root.join("vulnerabilities.json");
        fs::write(source, include_bytes!("../example.json")).unwrap();
        let mut captured = vec![];
        let result = deliver(&root, request(), |url, strict, body| {
            assert!(strict);
            assert_eq!(url, "https://example.invalid/api/oss/report/send");
            captured.extend_from_slice(body);
            Ok(200)
        })
        .unwrap();
        let data: Value = serde_json::from_slice(&captured).unwrap();
        assert_eq!(data.as_object().unwrap().len(), 5);
        assert_eq!(data["filename"], "strix-report-sample.pdf");
        assert_eq!(data["run_name"], "sample");
        assert_eq!(data["target"], "unknown target");
        assert_eq!(data["token"], "fixture");
        let password = result["password"].as_str().unwrap();
        assert_eq!(password.len(), 32);
        let next = deliver(&root, request(), |_, _, _| Ok(200)).unwrap();
        assert_ne!(next["password"], password);
        assert!(!String::from_utf8(captured).unwrap().contains(password));
        let mut doc = lopdf::Document::load_mem(
            &STANDARD
                .decode(data["pdf_base64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(doc.is_encrypted());
        assert!(doc.decrypt("wrong").is_err());
        doc.decrypt(password).unwrap();
        for (status, error) in [
            (401, "reverify"),
            (403, "forbidden"),
            (413, "too_large"),
            (429, "rate_limited"),
            (302, "unavailable"),
        ] {
            let response = deliver(&root, request(), |_, _, _| Ok(status)).unwrap();
            assert_eq!(response, json!({"error":error}));
        }
        fs::remove_dir_all(root).unwrap();
    }
}
