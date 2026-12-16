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
