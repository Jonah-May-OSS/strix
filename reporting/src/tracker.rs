use crate::{Options, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, io::Write, time::Duration};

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
    if response.status().as_u16() != 201 {
        return Err(format!(
            "tracker returned HTTP {}, check before retrying",
            response.status().as_u16()
        )
        .into());
    }
    response
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_to_vec()
        .map_err(|_| "created without a readable receipt, check the tracker before retrying".into())
}

pub fn process(opts: &Options, payload: &[u8], out: &mut dyn Write) -> Result<()> {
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
            let response = send(&opts.mode, &url, payload)?;
            writeln!(out, "{}", receipt(&opts.mode, target, &response)?)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
