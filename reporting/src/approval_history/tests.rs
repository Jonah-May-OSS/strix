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
    fn version(&self) -> Result<Vec<u8>> {
        version(&self.run(), inspect(&self.file())?)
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
    assert_eq!(log.version()?, b"none");
    assert_eq!(log.call(Action::Read)?, b"[]");
    assert!(!log.0.exists());
    log.append(Some(""))?;
    let version = log.version()?;
    assert_eq!(version.len(), 64);
    assert_eq!(version, log.version()?);
    log.append(None)?;
    assert_ne!(version, log.version()?);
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

#[test]
fn authenticated_transcript_invalidates_on_public_and_private_changes() -> Result<()> {
    let log = Log::new();
    let dir = PathBuf::from(log.run());
    let state = dir.join(".state");
    fs::create_dir_all(&state)?;
    let graph = state.join("agents.json");
    fs::write(
        &graph,
        r#"{"statuses":{"root":"completed","child":"running"},"names":{"child":"recon"},"parent_of":{"child":"root"}}"#,
    )?;
    let read = |tag: Option<&str>| -> Result<(String, Vec<u8>)> {
        let frame = log.call(Action::Snapshot {
            previous: tag.map(str::to_owned),
            external: None,
        })?;
        let (tag, json) = std::str::from_utf8(&frame)?.split_once('\t').unwrap();
        Ok((tag.into(), json.as_bytes().to_vec()))
    };
    let (tag, data) = read(None)?;
    let row: Value = serde_json::from_slice(&data)?;
    assert_eq!(row["events"], json!([]));
    assert_eq!(row["approval_history"], json!([]));
    let agents = row["agents"].as_array().unwrap();
    assert_eq!(agents.len(), 2);
    assert!(agents.iter().any(|a| a["id"] == "root"));
    let child = agents.iter().find(|a| a["id"] == "child").unwrap();
    assert_eq!(child["name"], "recon");
    assert_eq!(child["parent_id"], "root");
    assert!(read(Some(&tag))?.1.is_empty());
    log.append(Some("private fixture"))?;
    let (updated, data) = read(Some(&tag))?;
    assert_ne!(updated, tag);
    let row: Value = serde_json::from_slice(&data)?;
    assert_eq!(row["approval_history"][0]["summary"], "private fixture");
    assert!(read(Some(&updated))?.1.is_empty());
    let mut public = Vec::new();
    strix_viewer::replay(&dir, &mut public)?;
    let public: Value = serde_json::from_slice(&public)?;
    assert!(public.get("approval_history").is_none());
    fs::write(&graph, r#"{"statuses":{"root":"running"}}"#)?;
    let (changed, body) = read(Some(&updated))?;
    assert_ne!(updated, changed);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?["agents"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    fs::write(state.join("agents.db-wal"), "")?;
    assert_ne!(read(Some(&changed))?.0, changed);
    Ok(())
}

#[test]
fn override_requires_exactly_two_arrays_and_cannot_supply_private_history() -> Result<()> {
    let log = Log::new();
    let read = |raw: &str| {
        log.call(Action::Snapshot {
            previous: None,
            external: Some(raw.to_owned()),
        })
    };
    for bad in [
        "{}",
        "[]",
        r#"{"agents":[],"events":[],"approval_history":[]}"#,
        r#"{"agents":[],"events":null}"#,
        r#"{"agents":[],"events":[],"events":[]}"#,
        "{\"agents\":[],\n\"events\":[]}",
        r#"{"agents":[],"events":[]} trailing"#,
    ] {
        assert!(read(bad).is_err(), "{bad}");
    }
    let body = String::from_utf8(read(r#"{"agents":[],"events":[{"id":"demo"}]}"#)?)?;
    let row: Value = serde_json::from_str(body.split_once('\t').unwrap().1)?;
    assert_eq!(row["events"][0]["id"], "demo");
    assert_eq!(row["approval_history"], json!([]));
    Ok(())
}
