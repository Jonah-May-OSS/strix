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
    let mut terminal = vec![];
    terminal_history(&dir, 0, &mut terminal)?;
    let snapshot: Value = serde_json::from_slice(&terminal)?;
    drop(db);
    fs::remove_dir_all(&dir)?;
    let data: Value = serde_json::from_slice(&out)?;
    assert_eq!(data["events"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot[1], data["events"]);
    assert!(data["events"][0].to_string().contains("committed"));
    Ok(())
}

#[test]
fn internal_turn_classifier_matches_every_injected_form() {
    for text in [
        "[Message from recon (a1) | type=information | priority=normal]\nfound it",
        "[Message from recon (a1) | type=stalled | priority=high]\n[Agent stalled] recon (a1)",
        "[Message from system (system) | type=budget_extended | priority=normal]\n[Budget] extended",
        "[NOTICE] Turn budget: 350/500 used (70%).",
        "[URGENT] Scan cost budget: $9.50/$10.00 spent (95%).",
        "[CRITICAL] Turn budget: 480/500 used (96%).",
        "== Inherited context from parent (background only) ==",
        "Your previous message ended a turn without a tool call.",
        "Your previous response ended the autonomous run without a lifecycle tool call.",
    ] {
        assert!(internal(text), "{text}");
    }
}

#[test]
fn internal_turn_classifier_keeps_bracketed_user_text() {
    for text in [
        "[{\"id\": 1, \"role\": \"admin\"}, {\"id\": 2}]",
        "[link](https://example.com) check this endpoint",
        "[URGENT] stop testing the admin panel",
        "[2026-01-01 12:00:03] ERROR auth failed - look into this",
        "[note] creds are admin:hunter2",
        "[Agent] can you check this?",
        "[]",
        "check the coupon endpoint next",
        "Use creds admin:hunter2 for the login form",
        "stop",
    ] {
        assert!(!internal(text), "{text}");
    }
}

#[test]
fn terminal_retains_only_recent_calls_and_updates_by_agent() -> Result<()> {
    let mut replay = Replay::terminal(2);
    replay.message("root", "start", "user", "opening", "user_instruction")?;
    for agent in ["root", "child"] {
        replay.ingest(agent, json!({"role":"user","content":"task"}), "0")?;
        replay.ingest(
            agent,
            json!({"type":"function_call","call_id":"same","name":"demo"}),
            "1",
        )?;
    }
    replay.ingest(
        "root",
        json!({"type":"function_call_output","call_id":"same","output":"saved"}),
        "2",
    )?;
    replay.ingest("child", json!({"role":"user","content":"typed"}), "3")?;
    assert_eq!(replay.calls.len(), 1);
    replay.ingest(
        "child",
        json!({"type":"function_call_output","call_id":"same","output":"child"}),
        "4",
    )?;
    let window = replay.window.as_mut().unwrap();
    assert_eq!(window.events[0].tool_mut()?["data"]["result"], "child");
    assert_eq!(window.events[0].tool_mut()?["version"], 1);
    // The evicted root call can no longer be updated. Its result starts a new event.
    replay.ingest(
        "root",
        json!({"type":"function_call_output","call_id":"same","output":"late"}),
        "5",
    )?;
    assert_eq!(replay.calls.len(), 1);
    let mut out = vec![];
    replay.write(&mut out, vec![])?;
    let body: Value = serde_json::from_slice(&out)?;
    assert_eq!(body[1][0]["id"], "chat_4");
    assert_eq!(body[1][0]["data"]["content"], "typed");
    assert_eq!(body[1][1]["id"], "tool_5");
    assert_eq!(body[1][1]["data"]["tool_name"], "tool");
    assert_eq!(body[2], 3);
    assert_eq!(body[3], true);
    Ok(())
}

#[test]
fn terminal_keeps_agent_errors_and_opening_when_database_is_damaged() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("terminal-damaged-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let state = dir.join(".state");
    fs::create_dir(&state)?;
    fs::write(
        state.join("agents.json"),
        r#"{"statuses":{"root":"failed"},"errors":{"root":"example failure"}}"#,
    )?;
    fs::write(
        dir.join("run.json"),
        r#"{"instruction":"hidden","user_instruction":" Start ","start_time":"first"}"#,
    )?;
    fs::write(state.join("agents.db"), b"not a database")?;
    let mut out = vec![];
    terminal_history(&dir, 2, &mut out)?;
    let full = replay(&dir, vec![]);
    fs::remove_dir_all(dir)?;
    assert!(full.is_err());
    let body: Value = serde_json::from_slice(&out)?;
    assert_eq!(body[0][0]["error_message"], "example failure");
    assert_eq!(body[1][0]["data"]["content"], "Start");
    assert_eq!(body[1][0]["timestamp"], "first");
    assert_eq!(body[1].as_array().unwrap().len(), 1);
    Ok(())
}

#[test]
fn terminal_distinguishes_typed_text_from_tasks_for_each_agent() -> Result<()> {
    let mut replay = Replay::terminal(0);
    for (agent, role, content) in [
        ("root", "user", "root task"),
        ("root", "assistant", "starting"),
        ("child", "user", "child task"),
        ("root", "user", "[NOTICE] Turn budget: 2"),
        ("root","user","[Message from system (system) | type=auto_resume | priority=normal]\nWaiting timeout reached."),
        ("root","user","[Message from recon (a1) | type=stalled | priority=high]\n[Agent stalled] recon (a1) kept ending turns"),
        ("root","user","Your previous message ended a turn without a tool call. Plain text never ends execution."),
        ("root","assistant","continuing"),
        ("child", "user", "typed follow-up"),
        ("root","user","check the coupon endpoint next"),
        ("root","assistant","on it"),
        ("root","user","[NOTICE] Turn budget: 350/500 used (70%)."),
        ("root", "user", "[URGENT] stop"),
    ] {
        replay.ingest(agent, json!({"role":role,"content":content}), "now")?;
    }
    let mut out = vec![];
    replay.write(&mut out, vec![])?;
    let body: Value = serde_json::from_slice(&out)?;
    let events = body[1].as_array().unwrap();
    let messages: Vec<_> = events
        .iter()
        .map(|e| {
            (
                e["agent_id"].as_str().unwrap(),
                e["data"]["role"].as_str().unwrap(),
                e["data"]["content"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        messages,
        [
            ("root", "assistant", "starting"),
            ("root", "assistant", "continuing"),
            ("child", "user", "typed follow-up"),
            ("root", "user", "check the coupon endpoint next"),
            ("root", "assistant", "on it"),
            ("root", "user", "[URGENT] stop"),
        ]
    );
    assert_eq!(body[3], false);
    Ok(())
}

#[test]
fn repeated_call_ids_keep_arguments_and_results_scoped_to_their_agent() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("viewer-scope-{}", std::process::id()));
    let state = dir.join(".state");
    fs::create_dir_all(&state)?;
    fs::write(
        state.join("agents.json"),
        r#"{"statuses":{"root":"completed","child":"running"}}"#,
    )?;
    let db = Connection::open(state.join("agents.db"))?;
    db.execute_batch("CREATE TABLE agent_messages(id INTEGER PRIMARY KEY,session_id TEXT,message_data TEXT,created_at TEXT);")?;
    for agent in ["root", "child"] {
        for msg in [
            json!({"type":"function_call","call_id":"shared","name":"example","arguments":json!({"text":agent}).to_string()}),
            json!({"type":"function_call_output","call_id":"shared","output":json!({"success":true,"output":agent}).to_string()}),
        ] {
            db.execute("INSERT INTO agent_messages(session_id,message_data,created_at) VALUES(?,?,'2026-01-01T00:00:00Z')",[agent,&msg.to_string()])?;
        }
    }
    drop(db);
    let mut bytes = Vec::new();
    replay(&dir, &mut bytes)?;
    fs::remove_dir_all(dir)?;
    let result: Value = serde_json::from_slice(&bytes)?;
    let events = result["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    for agent in ["root", "child"] {
        let event = events.iter().find(|e| e["agent_id"] == agent).unwrap();
        assert_eq!(event["type"], "tool");
        assert_eq!(event["data"]["args"]["text"], agent);
        assert_eq!(event["data"]["result"]["output"], agent);
    }
    Ok(())
}

#[test]
fn open_wal_preserves_event_order_and_scopes_tool_results() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("transcript-events-{}", std::process::id()));
    let state = dir.join(".state");
    fs::create_dir_all(&state)?;
    fs::write(
        dir.join("run.json"),
        r#"{"user_instruction":" Start ","start_time":"today"}"#,
    )?;
    fs::write(
        state.join("agents.json"),
        r#"{"statuses":{"z":"running","a":"completed"},"names":{"z":"Root"},"parent_of":{"a":"z"},"errors":{"a":"Example"}}"#,
    )?;
    let db = Connection::open(state.join("agents.db"))?;
    db.execute_batch("PRAGMA journal_mode=WAL;
        CREATE TABLE agent_messages(id INTEGER PRIMARY KEY, session_id TEXT, message_data TEXT, created_at TEXT);")?;
    for (agent, row) in [
        ("z", json!({"role":"user","content":"internal"})),
        (
            "z",
            json!({"role":"user","content":"[NOTICE] Turn budget: 1"}),
        ),
        (
            "z",
            json!({"role":"user","content":["hello",{"text":" world"}]}),
        ),
        ("unknown", json!({"role":"assistant","content":"ignored"})),
        (
            "z",
            json!({"type":"function_call","name":"call_mcp","arguments":r#"{"connection":"demo","tool":"lookup"}"#,"call_id":"1"}),
        ),
        (
            "a",
            json!({"type":"function_call","name":"example","arguments":{},"call_id":"1"}),
        ),
        ("a", json!({"role":"assistant","content":"reply"})),
        (
            "z",
            json!({"type":"function_call_output","call_id":"1","output":r#"{"success":false}"#}),
        ),
        (
            "a",
            json!({"type":"function_call_output","call_id":"1","output":[{"type":"input_image","image_url":"data:image/png;base64,AA=="}]}),
        ),
        (
            "z",
            json!({"type":"function_call_output","call_id":"orphan","output":"text"}),
        ),
    ] {
        db.execute("INSERT INTO agent_messages(session_id,message_data,created_at) VALUES(?,?,'2026-12-03T05:06:07.12-05:00')",[agent,&row.to_string()])?;
    }
    db.execute("INSERT INTO agent_messages(session_id,message_data,created_at) VALUES('z','invalid','now')",[])?;
    let mut out = Vec::new();
    replay(&dir, &mut out)?;
    let mut terminal = Vec::new();
    terminal_history(&dir, 0, &mut terminal)?;
    drop(db);
    fs::remove_dir_all(dir)?;
    let mut data: Value = serde_json::from_slice(&out)?;
    let mut tui: Value = serde_json::from_slice(&terminal)?;
    for agents in [&mut data["agents"], &mut tui[0]] {
        for agent in agents.as_array_mut().unwrap() {
            let fields = agent.as_object_mut().unwrap();
            fields.remove("created_at");
            fields.remove("updated_at");
        }
    }
    assert_eq!(data["agents"], tui[0]);
    assert_eq!(data["agents"][0]["id"], "z");
    assert_eq!(data["agents"][1]["id"], "a");
    let events = &data["events"];
    assert_eq!(events, &tui[1]);
    let ids: Vec<_> = events
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["chat_1", "chat_2", "tool_3", "tool_4", "chat_5", "tool_6"]
    );
    assert_eq!(events[0]["data"]["content"], "Start");
    assert_eq!(events[1]["data"]["content"], "hello world");
    assert_eq!(events[1]["timestamp"], "2026-12-03T10:06:07.120000+00:00");
    assert_eq!(events[2]["data"]["mcp_connection"], "demo");
    assert_eq!(events[2]["data"]["status"], "failed");
    assert_eq!(events[3]["data"]["result"]["type"], "image");
    assert_eq!(events[5]["data"]["result"], "text");
    Ok(())
}

#[test]
fn only_user_instruction_opens_saved_history_before_typed_messages() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("transcript-opening-{}", std::process::id()));
    let state = dir.join(".state");
    fs::create_dir_all(&state)?;
    fs::write(
        state.join("agents.json"),
        r#"{"statuses":{"root":"completed"}}"#,
    )?;
    let db = Connection::open(state.join("agents.db"))?;
    db.execute_batch(r#"CREATE TABLE agent_messages(id INTEGER PRIMARY KEY, session_id TEXT,message_data TEXT,created_at TEXT);
        INSERT INTO agent_messages VALUES
        (1,'root','{"role":"user","content":"task"}','first'),
        (2,'root','{"role":"assistant","content":"starting"}','second'),
        (3,'root','{"role":"user","content":"also check coupons"}','third');"#)?;
    drop(db);
    let start = "2026-01-01T00:00:00+00:00";
    let mut run =
        json!({"start_time":start,"instruction":"[diff-scope preamble]\n\naudit the auth flow"});
    for has_opening in [false, true] {
        if has_opening {
            run["user_instruction"] = json!("audit the auth flow");
        }
        fs::write(dir.join("run.json"), serde_json::to_vec(&run)?)?;
        let mut out = vec![];
        terminal_history(&dir, 0, &mut out)?;
        let data: Value = serde_json::from_slice(&out)?;
        assert_eq!(data[3], has_opening);
        let rows = data[1].as_array().unwrap();
        let offset = usize::from(has_opening);
        assert_eq!(rows.len(), offset + 2);
        if has_opening {
            assert_eq!(rows[0]["data"]["content"], "audit the auth flow");
            assert_eq!(rows[0]["timestamp"], start);
        }
        assert_eq!(rows[offset]["data"]["content"], "starting");
        assert_eq!(rows[offset + 1]["data"]["content"], "also check coupons");
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}
