//! Shared by the standalone server and the application's private viewer pipe.
use crate::{session_asset, Result};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

pub fn run_directory(base: &Path, name: &str) -> Option<PathBuf> {
    if Path::new(name).file_name() != Some(name.as_ref()) || name.contains(['/', '\\']) {
        return None;
    }
    let candidate = base.join(name);
    if !candidate.symlink_metadata().ok()?.is_dir()
        || !candidate
            .join("run.json")
            .symlink_metadata()
            .ok()?
            .is_file()
    {
        return None;
    }
    Some(candidate)
}

pub(super) fn asset_frame(path: &str, mut output: impl Write) -> Result<()> {
    let (mime, bytes) = session_asset(path).ok_or("missing embedded viewer")?;
    writeln!(output, "{mime}\t{}", bytes.len())?;
    output.write_all(bytes)?;
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn missing_saved_artifacts_have_empty_defaults() -> Result<()> {
        let root = std::env::temp_dir().join(format!("viewer-defaults-{}", std::process::id()));
        fs::create_dir(&root)?;
        for (kind, expected) in [
            ("vulnerabilities", serde_json::json!([])),
            ("report", serde_json::json!({"markdown":""})),
        ] {
            let mut bytes = Vec::new();
            crate::saved(&root, kind, &mut bytes)?;
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes)?,
                expected
            );
        }
        fs::remove_dir(root)?;
        Ok(())
    }

    #[test]
    fn only_direct_runs_with_real_records_are_visible() -> Result<()> {
        let base = std::env::temp_dir().join(format!("viewer-direct-{}", std::process::id()));
        fs::create_dir(&base)?;
        let beta = base.join("beta");
        fs::create_dir(&beta)?;
        assert!(run_directory(&base, "beta").is_none());
        fs::write(beta.join("run.json"), "{}")?;
        assert_eq!(run_directory(&base, "beta"), Some(beta.clone()));
        for name in [
            "nope",
            "../secret",
            "../../etc",
            "../beta",
            "./beta",
            "a/../beta",
            r"a\..\beta",
            "",
        ] {
            assert_eq!(run_directory(&base, name), None);
        }
        #[cfg(unix)]
        {
            let alias = base.join("alias");
            std::os::unix::fs::symlink(&beta, &alias)?;
            assert!(run_directory(&base, "alias").is_none());
            fs::remove_file(alias)?;
        }
        fs::remove_file(beta.join("run.json"))?;
        fs::remove_dir(beta)?;
        fs::remove_dir(base)?;
        Ok(())
    }

    #[test]
    fn binary_frames_only_serve_embedded_files() -> Result<()> {
        let mut output = Vec::new();
        asset_frame("/logo.png", &mut output)?;
        let (mime, bytes) = session_asset("/logo.png").unwrap();
        assert_eq!(mime, "image/png");
        assert!(bytes.starts_with(b"\x89PNG"));
        assert!(output.starts_with(format!("image/png\t{}\n", bytes.len()).as_bytes()));
        assert!(output.ends_with(bytes));
        let home = session_asset("/").unwrap();
        assert!(home.0.starts_with("text/html"));
        let html = std::str::from_utf8(home.1)?;
        assert!(html.contains("<!doctype html>"));
        let (_, tail) = html.split_once("src=\"./").ok_or("missing script")?;
        let (script, _) = tail.split_once('"').ok_or("invalid script path")?;
        let (mime, js) = session_asset(script).ok_or("missing script asset")?;
        assert_eq!(mime, "text/javascript");
        assert!(js.len() > 1024);
        output.clear();
        asset_frame(script, &mut output)?;
        assert!(output.starts_with(format!("{mime}\t{}\n", js.len()).as_bytes()));
        assert!(output.ends_with(js));
        for path in ["/agents/root", "/../../secret.txt", "/../run.json"] {
            assert_eq!(session_asset(path), Some(home));
        }
        Ok(())
    }
}
