//! SARIF provenance is meaningful only when a report has one repository.
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

// Keep only the most recent report's attribution in this private worker.
// The hash avoids retaining unrelated target details after publication.
#[derive(Default)]
pub(super) struct Cache {
    current: Option<(PathBuf, [u8; 32], Option<Value>)>,
}

impl Cache {
    pub(super) fn resolve(
        &mut self,
        file: &Path,
        run: &Value,
        started: &Value,
        targets: &Value,
        git: Option<&Path>,
    ) -> crate::Result<Option<Value>> {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        serde_json::to_writer(&mut hash, &(run, started, targets))?;
        let key: [u8; 32] = hash.finalize().into();
        if let Some((saved, fingerprint, value)) = &self.current {
            if saved == file && *fingerprint == key {
                return Ok(value.clone());
            }
        }
        let value = context(targets, git);
        self.current = Some((file.to_owned(), key, value.clone()));
        Ok(value)
    }
}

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

    #[test]
    fn git_attribution_is_pinned_for_one_run_and_refreshes_on_reset() -> crate::Result<()> {
        use crate::records::tests::Fixture;
        let root = Fixture::new();
        let git = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|dir| dir.join(format!("git{}", std::env::consts::EXE_SUFFIX)))
            .find(|path| path.is_absolute() && path.is_file())
            .ok_or("git missing")?;
        let run = |args: &[&str]| -> crate::Result<String> {
            let out = Command::new(&git)
                .current_dir(&root.0)
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=t@example.com",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=empty-hooks",
                ])
                .args(args)
                .output()?;
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(String::from_utf8(out.stdout)?.trim().to_owned())
        };
        run(&["init", "-b", "main"])?;
        run(&["commit", "--allow-empty", "-m", "fixture"])?;
        let head = run(&["rev-parse", "HEAD"])?;
        let targets = json!([{"type":"repository","details":{"target_repo":"https://github.com/acme/widget","cloned_repo_path":root.0}}]);
        let file = root.0.join("run.json");
        let mut cache = Cache::default();
        let lookup = |cache: &mut Cache, start: &str| {
            cache.resolve(&file, &json!("t"), &json!(start), &targets, Some(&git))
        };
        let ctx = lookup(&mut cache, "then")?.unwrap();
        assert_eq!(
            ctx,
            json!({"repositoryUri":"https://github.com/acme/widget",
            "repositoryFullName":"acme/widget","commitSha":head,"branch":"main","ref":"refs/heads/main"})
        );
        run(&["checkout", "--detach", &head])?;
        assert_eq!(lookup(&mut cache, "then")?, Some(ctx));
        super::super::dispatch("report-state\t{\"action\":\"begin\"}", &mut cache)?;
        let detached = lookup(&mut cache, "then")?.unwrap();
        assert_eq!(detached["commitSha"], head);
        assert!(detached.get("branch").is_none() && detached.get("ref").is_none());
        run(&["checkout", "main"])?;
        assert_eq!(lookup(&mut cache, "later")?.unwrap()["branch"], "main");
        Ok(())
    }
}
