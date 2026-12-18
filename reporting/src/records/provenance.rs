//! SARIF provenance is meaningful only when a report has one repository.
use serde_json::{json, Value};
use std::{
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn full_name(uri: &str) -> Option<String> {
    let uri = uri.trim().trim_end_matches('/');
    let uri = uri.strip_suffix(".git").unwrap_or(uri);
    let path = if let Some((_, rest)) = uri.split_once("://") {
        rest.split_once('/')?.1
    } else if let Some((_, rest)) = uri.split_once('@') {
        rest.split_once(':')?.1
    } else {
        uri
    };
    let mut parts = path.rsplit('/').filter(|s| !s.is_empty());
    let repo = parts.next()?;
    let owner = parts.next()?;
    Some(format!("{owner}/{repo}"))
}

fn revision(git: &Path, dir: &Path, branch: bool) -> Option<String> {
    if !git.is_absolute() || !dir.is_dir() {
        return None;
    }
    let mut cmd = Command::new(git);
    cmd.arg("-C").arg(dir).arg("rev-parse");
    if branch {
        cmd.arg("--abbrev-ref");
    }
    let mut child = cmd
        .arg("HEAD")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let start = Instant::now();
    while child.try_wait().ok()?.is_none() {
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().ok()?;
    let value = std::str::from_utf8(&output.stdout).ok()?.trim();
    (output.status.success() && !value.is_empty() && value != "HEAD").then(|| value.to_owned())
}

pub(super) fn context(targets: &Value, git: Option<&Path>) -> Option<Value> {
    let mut repos = targets
        .as_array()?
        .iter()
        .filter(|t| t["type"] == "repository");
    let details = &repos.next()?["details"];
    if repos.next().is_some() {
        return None;
    }
    let uri = details["target_repo"].as_str()?.trim();
    if uri.is_empty() {
        return None;
    }
    let mut ctx = json!({"repositoryUri":uri});
    if let Some(name) = full_name(uri) {
        ctx["repositoryFullName"] = json!(name);
    }
    if let (Some(git), Some(path)) = (
        git,
        details["cloned_repo_path"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        let root = Path::new(path);
        if let Some(sha) = revision(git, root, false) {
            ctx["commitSha"] = json!(sha);
        }
        if let Some(branch) = revision(git, root, true) {
            ctx["branch"] = json!(branch);
            ctx["ref"] = json!(format!("refs/heads/{branch}"));
        }
    }
    Some(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn common_forms_and_ambiguous_targets() {
        for uri in [
            "https://github.com/acme/widget",
            "https://github.com/acme/widget.git",
            "git@github.com:acme/widget.git",
            "acme/widget",
            "ssh://git@github.com:22/acme/widget.git",
        ] {
            assert_eq!(full_name(uri).as_deref(), Some("acme/widget"));
            let repo = json!({"type":"repository","details":{"target_repo":uri}});
            assert_eq!(
                context(&json!([repo]), None),
                Some(json!({"repositoryUri":uri,"repositoryFullName":"acme/widget"}))
            );
            assert_eq!(context(&json!([repo, repo]), None), None);
        }
        for name in ["", "nothost", "https://example.org/a"] {
            assert_eq!(full_name(name), None);
        }
        assert_eq!(context(&json!([{"type":"web_application"}]), None), None);
        assert_eq!(
            context(
                &json!([{"type":"repository","details":{"target_repo":" "}}]),
                None
            ),
            None
        );
    }
}
