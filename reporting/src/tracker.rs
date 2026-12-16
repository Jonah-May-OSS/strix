use crate::{Options, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, io::Write, time::Duration};

const USAGE: &str = "Usage:
  strix ticket github REPORT FINDING_ID --repo OWNER/REPO [--submit SHA256]
  strix ticket jira REPORT FINDING_ID --site NAME.atlassian.net --project KEY [--issue-type Task] [--submit SHA256]

REPORT is a run directory or vulnerabilities.json. Preview is the default.
Review the destination and content before repeating with --submit SHA256.
Use -- before positional arguments beginning with a dash.";

/// The app's ticket command always requires a destination. It cannot dispatch
/// other reporter commands, write files or send a preview implicitly.
pub(crate) fn ticket_options(args: Vec<String>) -> Result<Option<Options>> {
    let mut args = args.into_iter();
    let provider = args.next().ok_or(USAGE)?;
    match provider.as_str() {
        "-h" | "--help" => {
            println!("{USAGE}");
            return Ok(None);
        }
        "github" | "jira" => {}
        _ => return Err(USAGE.into()),
    }
    let mut normalized = vec![provider];
    while let Some(arg) = args.next() {
        if arg == "--" {
            normalized.push(arg);
            normalized.extend(args);
            break;
        }
        if matches!(arg.as_str(), "-h" | "--help") {
            println!("{USAGE}");
            return Ok(None);
        }
        if arg.starts_with('-') && arg != "-" {
            let (flag, value) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
            if !matches!(
                flag,
                "--repo" | "--site" | "--project" | "--issue-type" | "--submit"
            ) {
                return Err(USAGE.into());
            }
            normalized.push(flag.to_owned());
            normalized.push(match value {
                Some(value) => value.to_owned(),
                None => args
                    .next()
                    .filter(|v| !v.starts_with('-'))
                    .ok_or("missing option value")?,
            });
        } else {
            normalized.push(arg);
        }
    }
    let mut opts = Options::parse(normalized).map_err(|_| USAGE)?;
    if opts.target.is_none() {
        return Err(USAGE.into());
    }
    // Treat '-' as a literal path, as in the original application CLI.
    opts.input = std::path::absolute(opts.input)?;
    Ok(Some(opts))
}

fn endpoint(provider: &str, target: &str) -> Result<String> {
    let valid =
        |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
    if provider == "github" {
        let (org, name) = target.split_once('/').ok_or("expected OWNER/REPO")?;
        if !valid(org)
            || matches!(name, "" | "." | "..")
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        {
            return Err("invalid GitHub repository".into());
        }
        Ok(format!("https://api.github.com/repos/{target}/issues"))
    } else {
        let site = target
            .strip_suffix(".atlassian.net")
            .ok_or("expected NAME.atlassian.net")?;
        if !valid(site) || site.starts_with('-') || site.ends_with('-') || site.len() > 63 {
            return Err("invalid Jira site".into());
        }
        Ok(format!("https://{target}/rest/api/3/issue"))
    }
}

fn secret(name: &str) -> Result<String> {
    env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty() && !v.contains(['\n', '\r']))
        .ok_or_else(|| format!("set {name} to submit").into())
}

fn receipt(provider: &str, target: &str, body: &[u8]) -> Result<String> {
    if let Ok(data) = serde_json::from_slice::<Value>(body) {
        if provider == "github" {
            if let Some(n) = data["number"].as_u64().filter(|n| *n > 0) {
                return Ok(format!("https://github.com/{target}/issues/{n}"));
            }
        } else if let Some(key) = data["key"].as_str() {
            if let Some((project, number)) = key.split_once('-') {
                if !project.is_empty()
                    && project
                        .bytes()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
                    && !number.is_empty()
                    && number.bytes().all(|c| c.is_ascii_digit())
                {
                    return Ok(format!("https://{target}/browse/{key}"));
                }
            }
        }
    }
    Err("created without a valid receipt, check the tracker before retrying".into())
}

pub(crate) fn tls_config(strict: bool) -> ureq::tls::TlsConfigBuilder {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let mut crypto = default_provider();
    let hybrid = kx_group::X25519MLKEM768;
    crypto
        .kx_groups
        .retain(|g| !strict && g.name() != hybrid.name());
    crypto.kx_groups.insert(0, hybrid);
    if strict {
        crypto.cipher_suites.retain(|s| s.tls13().is_some());
    }
    ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(crypto))
}

fn send(provider: &str, url: &str, body: &[u8]) -> Result<Vec<u8>> {
    let auth = if provider == "github" {
        format!("Bearer {}", secret("GITHUB_TOKEN")?)
    } else {
        format!(
            "Basic {}",
            STANDARD.encode(format!(
                "{}:{}",
                secret("JIRA_EMAIL")?,
                secret("JIRA_API_TOKEN")?
            ))
        )
    };
    let strict = match env::var("STRIX_REQUIRE_PQC").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => false,
        Ok("1") => true,
        _ => return Err("STRIX_REQUIRE_PQC must be 0 or 1".into()),
    };
    let agent = ureq::Agent::config_builder()
        .tls_config(tls_config(strict).build())
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(35)))
        .build()
        .new_agent();
    let mut response = agent
        .post(url)
        .header("Authorization", auth)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("User-Agent", "strix-report")
        .send(body)
        .map_err(|_| "submission outcome unknown, check the tracker before retrying")?;
    validate_status(response.status().as_u16())?;
    response
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_to_vec()
        .map_err(|_| "created without a readable receipt, check the tracker before retrying".into())
}

fn validate_status(status: u16) -> Result<()> {
    if status != 201 {
        return Err(format!("tracker returned HTTP {}, check before retrying", status).into());
    }
    Ok(())
}

pub fn process(opts: &Options, payload: &[u8], out: &mut dyn Write) -> Result<()> {
    process_with(opts, payload, out, send)
}

fn process_with(
    opts: &Options,
    payload: &[u8],
    out: &mut dyn Write,
    submit: impl FnOnce(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<()> {
    let Some(target) = &opts.target else {
        return Ok(out.write_all(payload)?);
    };
    let url = endpoint(&opts.mode, target)?;
    let data: Value = serde_json::from_slice(payload)?;
    let preview = serde_json::to_vec_pretty(&json!({"url":url,"payload":data}))?;
    let digest = format!("{:x}", Sha256::digest(&preview));
    match &opts.submit {
        None => {
            out.write_all(&preview)?;
            out.write_all(b"\n")?;
            eprintln!("Review the destination and content. To send, repeat with --submit {digest}");
        }
        Some(d) if d != &digest => {
            return Err("preview mismatch, review the destination and content again".into())
        }
        Some(_) => {
            let response = submit(&opts.mode, &url, payload)?;
            writeln!(out, "{}", receipt(&opts.mode, target, &response)?)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn submit_only_reviewed_content() -> Result<()> {
        for (args, url, response, link) in [
            (
                vec!["github", "file", "id", "--repo", "a/b"],
                "https://api.github.com/repos/a/b/issues",
                r#"{"number":2}"#,
                "https://github.com/a/b/issues/2",
            ),
            (
                vec![
                    "jira",
                    "file",
                    "id",
                    "--site",
                    "demo.atlassian.net",
                    "--project",
                    "OPS",
                ],
                "https://demo.atlassian.net/rest/api/3/issue",
                r#"{"key":"OPS-12"}"#,
                "https://demo.atlassian.net/browse/OPS-12",
            ),
        ] {
            let mut opts = Options::parse(args.into_iter().map(String::from).collect())?;
            let payload = br#"{"summary":"Reviewed"}"#;
            let mut out = vec![];
            process_with(&opts, payload, &mut out, |_, _, _| {
                panic!("preview submitted")
            })?;
            assert_eq!(serde_json::from_slice::<Value>(&out)?["url"], url);
            opts.submit = Some(format!(
                "{:x}",
                Sha256::digest(out.strip_suffix(b"\n").unwrap())
            ));
            out.clear();
            assert!(process_with(&opts, b"{}", &mut out, |_, _, _| panic!(
                "changed payload submitted"
            ))
            .is_err());
            process_with(&opts, payload, &mut out, |provider, destination, body| {
                assert_eq!(provider, opts.mode);
                assert_eq!(destination, url);
                assert_eq!(body, payload);
                Ok(response.as_bytes().to_vec())
            })?;
            assert_eq!(String::from_utf8(out)?.trim(), link);
        }
        Ok(())
    }

    #[test]
    fn require_creation_status() {
        for status in [200, 202, 302, 403, 422, 500] {
            assert!(validate_status(status).is_err());
        }
        assert!(validate_status(201).is_ok());
    }

    #[test]
    fn validate_receipts() {
        assert_eq!(
            receipt("github", "a/b", br#"{"number":2}"#).unwrap(),
            "https://github.com/a/b/issues/2"
        );
        assert_eq!(
            receipt("jira", "demo.atlassian.net", br#"{"key":"OPS-12"}"#).unwrap(),
            "https://demo.atlassian.net/browse/OPS-12"
        );
        assert!(receipt("jira", "demo.atlassian.net", br#"{"key":"OPS-12/other"}"#).is_err());
        assert!(receipt("github", "a/b", b"{}").is_err());
    }
}
