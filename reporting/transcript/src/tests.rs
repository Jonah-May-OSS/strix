use super::*;

#[test]
fn timestamps() {
    assert_eq!(
        timestamp("2026-10-11 01:02:03"),
        "2026-10-11T01:02:03+00:00"
    );
    assert_eq!(
        timestamp("2026-10-11T01:02:03.10+02:00"),
        "2026-10-10T23:02:03.100000+00:00"
    );
    assert_eq!(timestamp("invalid"), "invalid");
}

#[test]
fn chat_filters_and_order() -> Result<()> {
    let mut replay = Replay::default();
    for text in [
        "task",
        " [Message from example]",
        "[NOTICE] Scan cost budget: 2",
        "[URGENT] stop",
    ] {
        replay.ingest("root", json!({"role":"user","content":text}), "now")?;
    }
    replay.ingest(
        "root",
        json!({"role":"assistant","content":[{"text":"résumé"}," ✔"]}),
        "now",
    )?;
    let mut bytes = vec![];
    replay.write(&mut bytes, vec![])?;
    let v: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(v["events"].as_array().unwrap().len(), 2);
    assert_eq!(v["events"][0]["data"]["content"], "[URGENT] stop");
    assert_eq!(v["events"][1]["data"]["content"], "résumé ✔");
    Ok(())
}

#[test]
fn updates_preserve_positions() -> Result<()> {
    let mut replay = Replay::default();
    for agent in ["root", "child"] {
        replay.ingest(
            agent,
            json!({"type":"function_call","call_id":"a","name":"example"}),
            "start",
        )?;
    }
    replay.ingest(
        "root",
        json!({"role":"assistant","content":"middle"}),
        "middle",
    )?;
    for agent in ["child", "root"] {
        replay.ingest(
            agent,
            json!({"type":"function_call_output","call_id":"a","output":agent}),
            "end",
        )?;
    }
    replay.ingest(
        "child",
        json!({"type":"function_call_output","call_id":"orphan","output":{"success":false}}),
        "end",
    )?;
    let mut bytes = vec![];
    replay.write(&mut bytes, vec![])?;
    let v: Value = serde_json::from_slice(&bytes)?;
    let events = &v["events"];
    assert_eq!(events[0]["data"]["result"], "root");
    assert_eq!(events[1]["data"]["result"], "child");
    assert_eq!(events[2]["id"], "chat_3");
    assert_eq!(events[3]["data"]["status"], "failed");
    assert_eq!(events[3]["version"], 1);
    Ok(())
}

#[test]
fn replay_reads_committed_wal_only() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("saved-wal-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let state = dir.join(".state");
    fs::create_dir(&state)?;
    fs::write(
        state.join("agents.json"),
        r#"{"statuses":{"z":"completed"}}"#,
    )?;
    let db = Connection::open(state.join("agents.db"))?;
    db.execute_batch(r#"PRAGMA journal_mode=WAL;
 CREATE TABLE agent_messages(id INTEGER PRIMARY KEY, session_id TEXT,message_data TEXT,created_at TEXT);
 INSERT INTO agent_messages VALUES(1,'z','invalid','now'),(2,'other','{}','now'),(3,'z','{"role":"assistant","content":"committed"}','now');
 BEGIN;
 INSERT INTO agent_messages VALUES(4,'z','{"role":"assistant","content":"pending"}','now');"#)?;
    let mut out = vec![];
    replay(&dir, &mut out)?;
    drop(db);
    fs::remove_dir_all(&dir)?;
    let data: Value = serde_json::from_slice(&out)?;
    assert_eq!(data["events"].as_array().unwrap().len(), 1);
    assert!(data["events"][0].to_string().contains("committed"));
    Ok(())
}
