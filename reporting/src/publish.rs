//! Private app publication for supplied records. Public exports never overwrite.
use crate::{bundle, render, sarif, Result};
use std::{
    fs,
    io::{BufRead, Write},
    path::Path,
};

/// Publication and withdrawal must use the same direct, unlinked directory.
pub(crate) fn findings_directory(root: &Path) -> Result<bool> {
    let target = root.join("vulnerabilities");
    match target.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
        Ok(meta)
            if meta.is_dir()
                && target.canonicalize()? == root.canonicalize()?.join("vulnerabilities") =>
        {
            Ok(true)
        }
        _ => Err("invalid findings directory".into()),
    }
}

#[derive(Default)]
pub(crate) struct Publication {
    pub count: usize,
    pub published: Vec<String>,
}

pub fn run(kind: &str, destination: &Path, input: impl BufRead, mut out: impl Write) -> Result<()> {
    let receipt = publish(kind, destination, input, false)?;
    if kind == "findings" {
        serde_json::to_writer(&mut out, &receipt.published)?;
        out.flush()?;
    }
    Ok(())
}

pub(crate) fn sync_findings(destination: &Path, input: impl BufRead) -> Result<Publication> {
    publish("findings", destination, input, true)
}

fn publish(
    kind: &str,
    destination: &Path,
    mut input: impl BufRead,
    compare: bool,
) -> Result<Publication> {
    if !matches!(kind, "findings" | "executive" | "coverage" | "sarif")
        || !destination.is_absolute()
    {
        return Err("invalid artifact destination".into());
    }
    let parent = if kind == "findings" {
        destination
    } else {
        destination.parent().ok_or("missing output directory")?
    };
    fs::create_dir_all(parent)?;
    let mut key = [0; 16];
    getrandom::fill(&mut key).map_err(|_| "no temporary directory entropy")?;
    let scratch = parent.join(format!(".strix-{:032x}", u128::from_le_bytes(key)));
    let dir = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.create(&scratch)?;
    let result = (|| -> Result<Publication> {
        let staged = scratch.join("artifact");
        if kind == "findings" {
            let initial = !findings_directory(destination)?;
            let count = if compare {
                bundle::stage_changes(input, &staged, (!initial).then_some(destination))?
            } else {
                bundle::stage(input, &staged)?
            };
            let target = destination.join("vulnerabilities");
            let markdown = staged.join("vulnerabilities");
            // On first publication install the whole validated directory in one rename.
            // Later updates replace only regenerated files, preserving prior Markdown.
            let mut published = Vec::new();
            for entry in fs::read_dir(&markdown)? {
                let file = entry?;
                let path = file.path();
                let id = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .ok_or("invalid staged name")?;
                if !initial {
                    fs::rename(&path, target.join(file.file_name()))?;
                }
                published.push(id.to_owned());
            }
            if initial {
                fs::rename(markdown, &target)?;
            }
            for name in ["vulnerabilities.csv", "vulnerabilities.json"] {
                fs::rename(staged.join(name), destination.join(name))?;
            }
            return Ok(Publication { count, published });
        }
        let mut file = bundle::output(&staged)?;
        match kind {
            "sarif" => sarif::serialize(input, &mut file)?,
            "coverage" => {
                let doc: serde_json::Value = serde_json::from_reader(input)?;
                if !doc.is_object() {
                    return Err("expected coverage document".into());
                }
                serde_json::to_writer_pretty(&mut file, &doc)?;
            }
            "executive" => {
                let mut body = String::new();
                input.read_to_string(&mut body)?;
                file.write_all(
                    render::executive(&body, time::OffsetDateTime::now_utc())?.as_bytes(),
                )?;
            }
            _ => unreachable!(),
        }
        file.flush()?;
        drop(file);
        fs::rename(staged, destination)?;
        Ok(Publication::default())
    })();
    // Only the directory created exclusively above is removed.
    fs::remove_dir_all(scratch)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn refuses_redirected_markdown_directory() -> Result<()> {
        let root = std::env::temp_dir().join(format!("publish-link-{}", std::process::id()));
        fs::create_dir(&root)?;
        fs::create_dir(root.join("other"))?;
        std::os::unix::fs::symlink(root.join("other"), root.join("vulnerabilities"))?;
        assert!(run(
            "findings",
            &root,
            &b"[]\n[{\"id\":\"one\"}]"[..],
            Vec::new()
        )
        .is_err());
        assert!(!root.join("other/one.md").exists());
        assert!(!root.join("vulnerabilities.json").exists());
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn publish_validated_artifacts_only() -> Result<()> {
        let root = std::env::temp_dir().join(format!("report-publish-{}", std::process::id()));
        fs::create_dir(&root)?;
        let mut ids = Vec::new();
        run("findings", &root, &b"[]\n[{\"id\":\"one\"}]"[..], &mut ids)?;
        assert_eq!(ids, br#"["one"]"#);
        let md = root.join("vulnerabilities/one.md");
        let original = fs::read(&md)?;
        let mut ids = Vec::new();
        run(
            "findings",
            &root,
            &b"[\"one\"]\n[{\"id\":\"one\",\"title\":\"updated\"}]"[..],
            &mut ids,
        )?;
        assert_eq!(ids, b"[]");
        assert_eq!(fs::read(md)?, original);
        let index = root.join("vulnerabilities.json");
        let prior = fs::read(&index)?;
        assert!(run(
            "findings",
            &root,
            &b"[]\n[{\"id\":\"new\"},{\"id\":\"../bad\"}]"[..],
            Vec::new()
        )
        .is_err());
        assert_eq!(fs::read(index)?, prior);
        assert!(!root.join("vulnerabilities/new.md").exists());
        let coverage = root.join("coverage.json");
        run("coverage", &coverage, &b"{}"[..], Vec::new())?;
        assert!(run("coverage", &coverage, &b"not JSON"[..], Vec::new()).is_err());
        assert_eq!(fs::read(coverage)?, b"{}");
        assert!(fs::read_dir(&root)?.all(|item| !item
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".strix-")));
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
