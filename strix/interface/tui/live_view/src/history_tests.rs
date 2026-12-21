//! Replay the persisted transcript through both live view classes.
use super::*;
use std::{collections::HashSet, fs, path::Path};
use tempfile::tempdir;

fn state_path(py: Python<'_>, root: &Path) -> PyResult<std::path::PathBuf> {
    let state = py
        .import("strix.core.paths")?
        .call_method1("runtime_state_dir", (root,))?
        .extract::<std::path::PathBuf>()?;
    fs::create_dir_all(&state)?;
    Ok(state)
}

fn save(py: Python<'_>, root: &Path, items: &[Map<'_>]) -> PyResult<()> {
    let state = state_path(py, root)?;
    fs::write(
        state.join("agents.json"),
        r#"{"statuses":{"root":"running"},"names":{"root":"recon"}}"#,
    )?;
    let db = py
        .import("sqlite3")?
        .call_method1("connect", (state.join("agents.db"),))?;
    let write = || -> PyResult<()> {
        db.call_method1("execute",("CREATE TABLE agent_messages(id INTEGER PRIMARY KEY, session_id TEXT, message_data TEXT, created_at TEXT)",))?;
        for (i, item) in items.iter().enumerate() {
            let id = i + 1;
            let row = py.import("json")?.call_method1("dumps", (item,))?;
            db.call_method1(
                "execute",
                (
                    "INSERT INTO agent_messages VALUES(?,?,?,?)",
                    (id, "root", row, format!("2026-01-01T00:00:{id:02}+00:00")),
                ),
            )?;
        }
        db.call_method0("commit")?;
        Ok(())
    };
    let result = write();
    db.call_method0("close")?;
    result
}

fn messages(view: &Obj<'_>) -> PyResult<Vec<String>> {
    let mut result = Vec::new();
    for event in view.getattr("events")?.try_iter()? {
        let event = event?;
        if event.get_item("type")?.eq("chat")? {
            let data = event.get_item("data")?;
            if get(&data, "role")?.eq("user")? {
                result.push(text(&data.get_item("content")?)?);
            }
        }
    }
    Ok(result)
}

#[test]
fn resume_hydrates_saved_agent_errors() -> PyResult<()> {
    let dir = tempdir()?;
    Python::attach(|py| {
        let state = state_path(py, dir.path())?;
        fs::write(
            state.join("agents.json"),
            r#"{"statuses":{"root":"failed"},"names":{"root":"Strix"},"parent_of":{"root":null},"errors":{"root":"provider rejected request"}}"#,
        )?;
        let view = py.get_type::<RollingView>().call0()?;
        view.call_method1("hydrate_from_run_dir", (dir.path(),))?;
        let agent = view.getattr("agents")?.get_item("root")?;
        assert!(agent.get_item("status")?.eq("failed")?);
        assert!(agent
            .get_item("error_message")?
            .eq("provider rejected request")?);
        Ok(())
    })
}

// Read executable literal nodes, ignoring comments and docstrings. An old
// quoted example in documentation must never satisfy the classifier test.
fn internal_turns(py: Python<'_>) -> PyResult<HashSet<String>> {
    let ast = py.import("ast")?;
    let source = include_str!("../../../../core/execution.py");
    let tree = ast.call_method1("parse", (source,))?;
    let mut docs = HashSet::new();
    let mut result = HashSet::new();
    for node in ast.call_method1("walk", (tree,))?.try_iter()? {
        let node = node?;
        let name = node.get_type().name()?;
        let value = match name.to_str()? {
            "Module" | "ClassDef" | "FunctionDef" | "AsyncFunctionDef" => {
                let body = node.getattr("body")?;
                if !body.is_empty()? {
                    let first = body.get_item(0)?;
                    if first.is_instance(&ast.getattr("Expr")?)? {
                        docs.insert(first.getattr("value")?.as_ptr());
                    }
                }
                continue;
            }
            "Constant"
                if !docs.contains(&node.as_ptr())
                    && node.getattr("value")?.is_instance_of::<PyString>() =>
            {
                node.getattr("value")?.extract::<String>()?
            }
            "JoinedStr" => {
                let mut joined = String::new();
                for part in node.getattr("values")?.try_iter()? {
                    let part = part?;
                    if part.is_instance(&ast.getattr("Constant")?)?
                        && part.getattr("value")?.is_instance_of::<PyString>()
                    {
                        joined.push_str(part.getattr("value")?.extract::<String>()?.as_str());
                    }
                }
                joined
            }
            _ => continue,
        };
        if value.starts_with("Your previous") {
            result.insert(value);
        }
    }
    Ok(result)
}

#[test]
fn internal_turns_are_not_attributed_to_the_user() -> PyResult<()> {
    let dir = tempdir()?;
    Python::attach(|py| {
        let turns = internal_turns(py)?;
        assert!(turns.len() >= 2);
        let mut items = Vec::new();
        for message in std::iter::once("task")
            .chain(turns.iter().map(String::as_str))
            .chain(["typed"])
        {
            items.push(kw!(py,"role"=>"user","content"=>message));
        }
        save(py, dir.path(), &items)?;
        let view = py.get_type::<View>().call0()?;
        view.call_method1("hydrate_from_run_dir", (dir.path(),))?;
        assert_eq!(messages(&view)?, ["typed"]);
        Ok(())
    })
}

#[test]
fn terminal_tail_and_live_updates_share_event_index() -> PyResult<()> {
    let dir = tempdir()?;
    Python::attach(|py| {
        save(
            py,
            dir.path(),
            &[
                kw!(py,"role"=>"assistant","content"=>"expired"),
                kw!(py,"type"=>"function_call","name"=>"sample","call_id"=>"saved"),
                kw!(py,"role"=>"assistant","content"=>"still visible"),
            ],
        )?;
        let view = py.get_type::<RollingView>().call0()?;
        view.setattr("_history_limit", 2)?;
        view.call_method1("hydrate_from_run_dir", (dir.path(),))?;
        let snapshot = view.call_method0("event_snapshot")?;
        let events = snapshot.get_item(1)?;
        assert_eq!(events.len()?, 2);
        assert!(events.get_item(0)?.get_item("id")?.eq("tool_2")?);
        assert!(events.get_item(1)?.get_item("id")?.eq("chat_3")?);
        view.call_method1(
            "_record_tool_output_data",
            ("root", kw!(py,"call_id"=>"saved","output"=>"done")),
        )?;
        let changed = view
            .call_method1("event_changes_since", (snapshot.get_item(0)?,))?
            .get_item(1)?;
        assert!(changed.eq([events.get_item(0)?])?);
        assert!(changed
            .get_item(0)?
            .get_item("data")?
            .get_item("result")?
            .eq("done")?);
        view.call_method1("record_user_message", ("root", "follow-up"))?;
        assert!(view
            .getattr("events")?
            .get_item(-1)?
            .get_item("id")?
            .eq("chat_4")?);
        Ok(())
    })
}

fn instruction_once(view: Obj<'_>) -> PyResult<()> {
    let py = view.py();
    let msg = "Review checkout";
    view.call_method1("set_user_instruction", (msg,))?;
    assert!(messages(&view)?.is_empty());
    view.call_method(
        "upsert_agent",
        ("ab12",),
        Some(&kw!(py,"name"=>"Strix","parent_id"=>py.None(),"status"=>"running")),
    )?;
    assert!(view.call_method0("flush_user_instruction")?.is_truthy()?);
    assert_eq!(messages(&view)?, [msg]);
    view.call_method(
        "upsert_agent",
        ("cd34",),
        Some(&kw!(py,"name"=>"recon","parent_id"=>"ab12","status"=>"running")),
    )?;
    view.call_method(
        "upsert_agent",
        ("ab12",),
        Some(&kw!(py,"status"=>"running")),
    )?;
    assert!(!view.call_method0("flush_user_instruction")?.is_truthy()?);
    assert_eq!(messages(&view)?, [msg]);
    Ok(())
}

#[test]
fn root_instruction_once() -> PyResult<()> {
    Python::attach(|py| instruction_once(py.get_type::<View>().call0()?))
}
#[test]
fn rolling_root_instruction_once() -> PyResult<()> {
    Python::attach(|py| instruction_once(py.get_type::<RollingView>().call0()?))
}

#[test]
fn blank_instruction_adds_nothing() -> PyResult<()> {
    Python::attach(|py| {
        let view = py.get_type::<View>().call0()?;
        view.call_method1("set_user_instruction", ("   ",))?;
        view.call_method1("set_user_instruction", (py.None(),))?;
        view.call_method(
            "upsert_agent",
            ("ab12",),
            Some(&kw!(py,"name"=>"Strix","parent_id"=>py.None(),"status"=>"running")),
        )?;
        assert!(messages(&view)?.is_empty());
        Ok(())
    })
}
