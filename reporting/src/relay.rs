//! Private viewer bridge. The browser session and stored identity stay in the viewer.
use crate::{findings, pdf, tracker, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, IsTerminal, Read},
    path::Path,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    app_url: String,
    token: String,
    strict: bool,
}

fn post(url: &str, strict: bool, body: &[u8]) -> Result<u16> {
    let client = ureq::Agent::config_builder()
        .tls_config(tracker::tls_config(strict).build())
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .new_agent();
    let response = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .send(body)?;
    Ok(response.status().as_u16())
}

fn deliver(
    root: &Path,
    request: Request,
    send: impl FnOnce(&str, bool, &[u8]) -> Result<u16>,
) -> Result<Value> {
    let base = request.app_url.trim_end_matches('/');
    let origin = base.strip_prefix("https://").ok_or("HTTPS required")?;
    if origin.is_empty()
        || origin.starts_with('/')
        || origin.contains(['@', '?', '#', '\\'])
        || origin.chars().any(|c| c.is_whitespace() || c.is_control())
        || request.token.trim().is_empty()
    {
        return Err("invalid relay configuration".into());
    }
    let path = root.join("run.json");
    if !path.symlink_metadata()?.is_file() {
        return Err("missing metadata".into());
    }
    let record: Value = serde_json::from_slice(&fs::read(path)?)?;
    if !matches!(
        record["status"].as_str(),
        Some("completed" | "failed" | "stopped" | "interrupted")
    ) || record["end_time"].as_str().is_none_or(str::is_empty)
    {
        return Ok(json!({"error":"run_not_finished"}));
    }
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
        "token":request.token,"pdf_base64":STANDARD.encode(&bytes),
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

pub fn run(root: &Path) -> Result<()> {
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err("private viewer pipes required".into());
    }
    let mut data = Vec::new();
    io::stdin().take(65537).read_to_end(&mut data)?;
    if data.len() > 65536 {
        return Err("oversized viewer request".into());
    }
    let request = serde_json::from_slice(&data).map_err(|_| "invalid viewer request")?;
    let response =
        deliver(root, request, post).unwrap_or_else(|_| json!({"error":"pdf_generation_failed"}));
    serde_json::to_writer(io::stdout().lock(), &response)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ciphertext_reaches_relay() {
        let root = std::env::temp_dir().join(format!("private-report-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let request = || Request {
            app_url: "https://example.invalid/".into(),
            token: "fixture".into(),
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
        let source = root.join("vulnerabilities.json");
        fs::write(&source, "[{}] trailing").unwrap();
        assert!(deliver(&root, request(), |_, _, _| panic!()).is_err());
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
