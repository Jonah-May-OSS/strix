//! Remove a withdrawn Markdown file only after the host callback succeeds.
//! Recheck both committed indexes in case a rollback or later edit intervened.
use crate::{bundle, publish, Result};
use serde::Deserialize;
use std::{fs, io::ErrorKind, path::Path};

#[derive(Deserialize)]
struct Finding {
    id: String,
}

#[derive(Deserialize)]
struct Withdrawal {
    id: String,
    deleted_at: String,
}

#[derive(Deserialize)]
struct Record {
    deleted_vulnerability_reports: Vec<serde_json::Value>,
}

fn regular(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
        Ok(meta) if meta.is_file() => Ok(true),
        _ => Err("expected regular report file".into()),
    }
}

pub(super) fn finish(input: &str) -> Result<()> {
    let (file, receipt) = input.split_once('\t').ok_or("missing withdrawal receipt")?;
    let file = super::path(file)?;
    let root = file.parent().ok_or("missing report directory")?;
    let Withdrawal { id, deleted_at } = serde_json::from_str(receipt)?;
    if !bundle::valid_id(&id) || deleted_at.is_empty() {
        return Err("invalid withdrawal receipt".into());
    }
    if !publish::findings_directory(root)? {
        return Ok(());
    }
    let markdown = root.join("vulnerabilities").join(format!("{id}.md"));
    if !regular(&markdown)? {
        return Ok(());
    }
    let index = root.join("vulnerabilities.json");
    if !regular(&file)? || !regular(&index)? {
        return Err("missing committed report index".into());
    }
    let record: Record = serde_json::from_slice(&fs::read(file)?)?;
    if !record
        .deleted_vulnerability_reports
        .iter()
        .any(|row| row["id"] == id && row["deleted_at"] == deleted_at)
    {
        return Err("withdrawal no longer recorded".into());
    }
    let active: Vec<Finding> = serde_json::from_slice(&fs::read(index)?)?;
    if active.iter().any(|row| row.id.eq_ignore_ascii_case(&id)) {
        return Err("finding still present in index".into());
    }
    fs::remove_file(markdown)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::tests::Fixture;
    use serde_json::json;

    fn request(root: &Path, id: &str) -> String {
        format!(
            "{}\t{}",
            json!(root.join("run.json")),
            json!({"id":id,"deleted_at":"then"})
        )
    }

    #[test]
    fn cleanup_requires_a_committed_receipt_and_no_active_alias() -> Result<()> {
        let Fixture(ref root) = Fixture::new();
        let folder = root.join("vulnerabilities");
        fs::create_dir(&folder)?;
        let file = folder.join("vuln-0009.md");
        let other = folder.join("vuln-0010.md");
        fs::write(&file, "previous")?;
        fs::write(&other, "keep")?;
        let input = request(root, "vuln-0009");
        let run = root.join("run.json");
        let index = root.join("vulnerabilities.json");
        fs::write(&index, "[]")?;
        assert!(finish(&input).is_err());
        let history = |stamp: &str| {
            json!({"deleted_vulnerability_reports":[{"id":"vuln-0009","deleted_at":stamp}]})
                .to_string()
        };
        fs::write(&run, history("different"))?;
        assert!(finish(&input).is_err());
        fs::write(&run, history("then"))?;
        for rows in [
            "{bad",
            "[{}]",
            r#"[{"id":"VULN-0009"}]"#,
            r#"[{"id":"vuln-0009"}]"#,
        ] {
            fs::write(&index, rows)?;
            assert!(finish(&input).is_err());
            assert_eq!(fs::read_to_string(&file)?, "previous");
        }
        fs::write(&index, r#"[{"id":"vuln-0010"}]"#)?;
        finish(&input)?;
        finish(&input)?;
        assert!(!file.exists());
        assert_eq!(fs::read_to_string(other)?, "keep");
        Ok(())
    }

    #[test]
    fn withdrawal_rejects_nonportable_identifiers_before_publication() {
        let root = Fixture::new();
        for id in [
            "",
            "../outside",
            "a/b",
            r"a\b",
            "x:stream",
            "NUL",
            "lpt1",
            "report.md",
        ] {
            assert!(finish(&request(&root.0, id)).is_err());
            let data = json!({"report":{"id":id}}).to_string();
            assert!(crate::records::findings::request("finding-deletion", &data).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn linked_directory_or_file_is_never_removed() -> Result<()> {
        use std::os::unix::fs::symlink;
        let root = Fixture::new();
        let folder = root.0.join("vulnerabilities");
        let elsewhere = root.0.join("elsewhere");
        fs::create_dir(&elsewhere)?;
        let original = elsewhere.join("id.md");
        fs::write(&original, "original")?;
        fs::write(
            root.0.join("run.json"),
            r#"{"deleted_vulnerability_reports":[{"id":"id","deleted_at":"then"}]}"#,
        )?;
        fs::write(root.0.join("vulnerabilities.json"), "[]")?;
        let input = request(&root.0, "id");
        symlink(&elsewhere, &folder)?;
        assert!(finish(&input).is_err());
        fs::remove_file(&folder)?;
        fs::create_dir(&folder)?;
        symlink(&original, folder.join("id.md"))?;
        assert!(finish(&input).is_err());
        assert!(folder.join("id.md").is_symlink());
        assert_eq!(fs::read_to_string(original)?, "original");
        Ok(())
    }
}
