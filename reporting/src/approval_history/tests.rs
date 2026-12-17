use super::*;

struct Log(PathBuf);

impl Log {
    fn new() -> Self {
        let mut key = [0; 16];
        getrandom::fill(&mut key).unwrap();
        Self(std::env::temp_dir().join(format!("private-history-{:x}", u128::from_le_bytes(key))))
    }
    fn run(&self) -> String {
        self.0.join("run-雪").to_string_lossy().into_owned()
    }
    fn file(&self) -> PathBuf {
        location(&self.0, &self.run()).unwrap()
    }
    fn call(&self, action: Action) -> Result<Vec<u8>> {
        handle(Request {
            root: self.0.clone(),
            run: self.run(),
            action,
        })
    }
    fn append(&self, summary: Option<&str>) -> Result<Vec<u8>> {
        self.call(Action::Append {
            agent_id: "root".into(),
            content: "Reviewed\n雪\t\"".into(),
            summary: summary.map(str::to_owned),
        })
    }
}
impl Drop for Log {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn private_append_replay_and_version() -> Result<()> {
    let log = Log::new();
    assert_eq!(log.call(Action::Version)?, b"none");
    assert_eq!(log.call(Action::Read)?, b"[]");
    assert!(!log.0.exists());
    log.append(Some(""))?;
    let version = log.call(Action::Version)?;
    assert_eq!(version.len(), 64);
    assert_eq!(version, log.call(Action::Version)?);
    log.append(None)?;
    assert_ne!(version, log.call(Action::Version)?);
    let entries: Vec<Value> = serde_json::from_slice(&log.call(Action::Read)?)?;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["agent_id"], "root");
    assert_eq!(entries[0]["content"], "Reviewed\n雪\t\"");
    OffsetDateTime::parse(entries[0]["timestamp"].as_str().unwrap(), &Rfc3339)?;
    assert_eq!(entries[0]["summary"], "");
    assert!(entries[1].get("summary").is_none());
    assert_eq!(fs::read_to_string(log.file())?.lines().count(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(log.0.metadata()?.mode() & 0o077, 0);
        assert_eq!(log.file().metadata()?.mode() & 0o077, 0);
    }
    Ok(())
}

#[test]
fn partial_and_invalid_records_are_skipped_and_unknown_fields_removed() -> Result<()> {
    let log = Log::new();
    log.append(Some("memo"))?;
    let mut file = open(&log.file(), true)?;
    file.write_all(b"{\"agent_id\":\nnull\n{}\n\xff\n")?;
    writeln!(
        file,
        "{}",
        json!({"agent_id":23,"content":"bad","timestamp":"now"})
    )?;
    writeln!(
        file,
        "{}",
        json!({"agent_id":"child","content":"Denied","timestamp":"now","summary":[],"extra":"private"})
    )?;
    file.write_all(b"{\"partial\":")?;
    drop(file);
    let rows: Vec<Value> = serde_json::from_slice(&log.call(Action::Read)?)?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["summary"], "memo");
    assert_eq!(
        rows[1],
        json!({"agent_id":"child","content":"Denied","timestamp":"now"})
    );
    Ok(())
}

#[test]
fn protocol_isolated_by_run_and_recovers_after_invalid_input() -> Result<()> {
    let log = Log::new();
    let write =
        json!({"op":"append","root":log.0,"run":log.run(),"agent_id":"root","content":"Reviewed"});
    let other = json!({"op":"read","root":log.0,"run":log.0.join("other")});
    let mut output = Vec::new();
    stream(format!("{{bad\n{write}\n{other}\n").as_bytes(), &mut output)?;
    assert_eq!(output, b"error\nok\n[]\n");
    assert!(location(Path::new("."), &log.run()).is_err());
    assert!(location(&log.0, "relative").is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn refuse_links_and_world_readable_files() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let log = Log::new();
    fs::create_dir(&log.0)?;
    let original = log.0.join("other");
    fs::write(&original, "existing")?;
    symlink(&original, log.file())?;
    assert!(log.append(None).is_err());
    assert!(log.call(Action::Read).is_err());
    fs::remove_file(log.file())?;
    fs::set_permissions(&original, fs::Permissions::from_mode(0o600))?;
    fs::hard_link(&original, log.file())?;
    assert!(log.append(None).is_err());
    fs::remove_file(&original)?;
    fs::set_permissions(log.file(), fs::Permissions::from_mode(0o644))?;
    assert!(log.append(None).is_err());
    assert!(log.call(Action::Read).is_err());
    assert_eq!(fs::read_to_string(log.file())?, "existing");
    Ok(())
}
