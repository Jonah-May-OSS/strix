//! A withdrawn finding must leave a durable audit trail. Failed writes
//! restore both in-memory state and every rendered index.
mod common;
use common::{run, Obj, Run};
use pyo3::{
    exceptions::PyRuntimeError,
    prelude::*,
    types::{IntoPyDict, PyDict, PyList},
};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

#[path = "common/record.rs"]
mod record;
use record::{AUTHOR, ID};
const HISTORY: &str = "deleted_vulnerability_reports";
const CALLBACK: &str = "vulnerability_deleted_callback";
const MD: &str = "vulnerabilities/vuln-0009.md";

struct Saved<'py> {
    path: PathBuf,
    original: Obj<'py>,
    calls: Bound<'py, PyList>,
}
impl<'py> Saved<'py> {
    fn new(r: &Run<'py>) -> PyResult<Self> {
        let py = r.state.py();
        let record = record::filed();
        let original = py
            .import("json")?
            .call_method1("loads", (record.to_string(),))?;
        r.state
            .getattr("vulnerability_reports")?
            .call_method1("append", (original.call_method0("copy")?,))?;
        r.state.call_method0("save_run_data")?;
        let path = r.state.getattr("_run_dir")?.extract::<PathBuf>()?;
        assert!(path.join(MD).exists());
        let calls = PyList::empty(py);
        r.state.setattr(CALLBACK, calls.getattr("append")?)?;
        Ok(Self {
            path,
            original,
            calls,
        })
    }
    fn read(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.path.join(name)).unwrap()).unwrap()
    }
    fn intact(&self, r: &Run<'_>) -> PyResult<()> {
        assert!(r
            .state
            .getattr("vulnerability_reports")?
            .eq([&self.original])?);
        assert!(self.path.join(MD).exists());
        let index = self.read("vulnerabilities.json");
        assert_eq!(index.as_array().unwrap().len(), 1);
        assert_eq!(index[0]["id"], ID);
        assert!(fs::read_to_string(self.path.join("vulnerabilities.csv"))?.contains(ID));
        assert!(self.read("run.json").get(HISTORY).is_none());
        assert!(!r.state.getattr("run_record")?.contains(HISTORY)?);
        Ok(())
    }
    fn withdrawn(&self, r: &Run<'_>) -> PyResult<()> {
        assert!(r.state.getattr("vulnerability_reports")?.is_empty()?);
        assert!(!self.path.join(MD).exists());
        assert_eq!(self.read("vulnerabilities.json"), json!([]));
        assert!(!fs::read_to_string(self.path.join("vulnerabilities.csv"))?.contains(ID));
        let run = self.read("run.json");
        let history = run[HISTORY].as_array().unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0]["id"], ID);
        assert_eq!(history[0]["severity"], "medium");
        assert!(!history[0]["deleted_at"].as_str().unwrap().is_empty());
        Ok(())
    }
}

fn delete<'p>(r: &Run<'p>, id: &str, reason: &str, agent: &str, name: &str) -> PyResult<Obj<'p>> {
    let args = [
        ("report_id", id),
        ("delete_reason", reason),
        ("agent_id", agent),
        ("agent_name", name),
    ]
    .into_py_dict(r.state.py())?;
    r.tools.call_method("_do_delete", (), Some(&args))
}
fn withdraw<'p>(r: &Run<'p>) -> PyResult<Obj<'p>> {
    delete(r, ID, "Disproved.", AUTHOR, "Recon Agent")
}

#[test]
fn withdrawn_finding_is_removed_from_every_artifact() -> PyResult<()> {
    run(|r| {
        let saved = Saved::new(r)?;
        let reason = "The cross-tenant read came from the harness reusing the victim's session.";
        let result = delete(r, ID, reason, AUTHOR, "Recon Agent")?;
        assert!(result.get_item("success")?.is_truthy()?);
        assert!(result.get_item("action")?.eq("deleted")?);
        assert!(result.get_item("report_id")?.eq(ID)?);
        assert!(result
            .get_item("title")?
            .extract::<String>()?
            .starts_with("Directus 11.5.1"));
        saved.withdrawn(r)?;
        assert_eq!(saved.calls.len(), 1);
        let report = saved.calls.get_item(0)?;
        assert!(report.get_item("id")?.eq(ID)?);
        assert!(report.get_item("agent_id")?.eq(AUTHOR)?);
        let entry = report.get_item("deletion")?;
        for (key, value) in [
            ("agent_id", AUTHOR),
            ("agent_name", "Recon Agent"),
            ("filed_by_agent_id", AUTHOR),
            ("reason", reason),
        ] {
            assert!(entry.get_item(key)?.eq(value)?);
        }
        Ok(())
    })
}

#[test]
fn audit_keeps_original_author_and_reviewer_separate() -> PyResult<()> {
    run(|r| {
        let saved = Saved::new(r)?;
        let result = delete(r, ID, "Disproved.", "834f79fb", "Validation Agent")?;
        assert!(result.get_item("success")?.is_truthy()?);
        saved.withdrawn(r)?;
        assert_eq!(saved.calls.len(), 1);
        assert!(saved.calls.get_item(0)?.get_item("id")?.eq(ID)?);
        let history = r.state.getattr("run_record")?.get_item(HISTORY)?;
        assert_eq!(history.len()?, 1);
        let entry = history.get_item(0)?;
        for (key, value) in [
            ("filed_by_agent_id", AUTHOR),
            ("agent_id", "834f79fb"),
            ("agent_name", "Validation Agent"),
        ] {
            assert!(entry.get_item(key)?.eq(value)?);
        }
        Ok(())
    })
}

#[pyfunction]
fn fail_after_index_update(state: &Obj<'_>, _record: &Obj<'_>) -> PyResult<()> {
    if !state.getattr("vulnerability_reports")?.is_empty()? {
        return Err(PyRuntimeError::new_err(
            "persistence ran before index update",
        ));
    }
    Err(PyRuntimeError::new_err("persistence failed"))
}

#[test]
fn failed_callback_restores_indexes() -> PyResult<()> {
    run(|r| {
        let saved = Saved::new(r)?;
        let py = r.state.py();
        let callback = py.import("functools")?.call_method1(
            "partial",
            (wrap_pyfunction!(fail_after_index_update, py)?, &r.state),
        )?;
        r.state.setattr(CALLBACK, callback)?;
        let result = withdraw(r)?;
        assert!(!result.get_item("success")?.is_truthy()?);
        let message = result.get_item("error")?.extract::<String>()?;
        assert!(message.contains("persistence failed") && message.contains("still on file"));
        saved.intact(r)
    })
}

fn disk_full(recover: bool) -> PyResult<()> {
    run(|r| {
        let saved = Saved::new(r)?;
        let py = r.state.py();
        let mock = py.import("unittest.mock")?;
        let error = py
            .import("builtins")?
            .call_method1("OSError", (28, "No space left on device"))?;
        let effects = PyList::empty(py);
        effects.append(&error)?;
        if recover {
            effects.append(mock.getattr("DEFAULT")?)?;
        }
        let args = PyDict::new(py);
        args.set_item("wraps", r.api.getattr("publish_run")?)?;
        args.set_item(
            "side_effect",
            if recover { effects.into_any() } else { error },
        )?;
        let publisher = mock.call_method("Mock", (), Some(&args))?;
        let patch = mock
            .getattr("patch")?
            .call_method1("object", (&r.api, "publish_run", publisher))?;
        patch.call_method0("start")?;
        let attempt = withdraw(r);
        patch.call_method0("stop")?;
        let result = attempt?;
        assert!(saved.calls.is_empty());
        assert!(!result.get_item("success")?.is_truthy()?);
        let message = result.get_item("error")?.extract::<String>()?;
        assert!(message.contains("No space left on device"), "{message}");
        if recover {
            assert!(message.contains("still on file"), "{message}");
        } else {
            assert!(message.contains("may be stale"));
            assert!(r
                .state
                .getattr("vulnerability_reports")?
                .eq([&saved.original])?);
            assert!(!r.state.getattr("run_record")?.contains(HISTORY)?);
            r.state.call_method0("save_run_data")?;
        }
        saved.intact(r)
    })
}

#[test]
fn failed_artifact_write_prevents_callback() -> PyResult<()> {
    disk_full(true)
}
#[test]
fn failed_rollback_warns_and_next_save_repairs_indexes() -> PyResult<()> {
    disk_full(false)
}

#[test]
fn retry_after_persistence_recovers_records_one_deletion() -> PyResult<()> {
    run(|r| {
        let saved = Saved::new(r)?;
        let py = r.state.py();
        let mock = py.import("unittest.mock")?.call_method0("Mock")?;
        let error = py
            .import("builtins")?
            .call_method1("RuntimeError", ("persistence failed",))?;
        mock.setattr("side_effect", [error, py.None().into_bound(py)])?;
        r.state.setattr(CALLBACK, mock)?;
        assert!(!withdraw(r)?.get_item("success")?.is_truthy()?);
        saved.intact(r)?;
        assert!(withdraw(r)?.get_item("success")?.is_truthy()?);
        saved.withdrawn(r)
    })
}

fn refused(id: &str, reason: &str, expected: &str) -> PyResult<()> {
    run(|r| {
        let saved = Saved::new(r)?;
        let result = delete(r, id, reason, AUTHOR, "Recon Agent")?;
        assert!(!result.get_item("success")?.is_truthy()?);
        assert!(result.get_item("error")?.contains(expected)?);
        assert!(saved.calls.is_empty());
        saved.intact(r)
    })
}

#[test]
fn empty_id() -> PyResult<()> {
    refused("  ", "reason", "report_id cannot be empty")
}
#[test]
fn empty_reason() -> PyResult<()> {
    refused(ID, "   ", "delete_reason cannot be empty")
}
#[test]
fn unknown_report() -> PyResult<()> {
    refused("vuln-0404", "reason", "not found")
}

#[test]
fn invocation_preserves_caller_identity() -> PyResult<()> {
    run(|r| {
        let saved = Saved::new(r)?;
        let py = r.state.py();
        let coordinator = py.import("types")?.call_method0("SimpleNamespace")?;
        coordinator.setattr("names", [(AUTHOR, "Recon Agent")].into_py_dict(py)?)?;
        let context = PyDict::new(py);
        context.set_item("agent_id", AUTHOR)?;
        context.set_item("coordinator", coordinator)?;
        let args = PyDict::new(py);
        args.set_item("context", context)?;
        args.set_item("tool_name", "delete_vulnerability_report")?;
        args.set_item("tool_call_id", "call-1")?;
        args.set_item("tool_arguments", "{}")?;
        let ctx = py
            .import("agents.tool_context")?
            .call_method("ToolContext", (), Some(&args))?;
        let tool = r.tools.getattr("delete_vulnerability_report")?;
        let body = json!({"report_id":ID,"delete_reason":"Disproved on re-test."});
        let op = tool.call_method1("on_invoke_tool", (ctx, body.to_string()))?;
        let raw = py
            .import("asyncio")?
            .call_method1("run", (op,))?
            .extract::<String>()?;
        let result: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(result["success"], true);
        saved.withdrawn(r)?;
        let first = r
            .state
            .getattr("run_record")?
            .get_item(HISTORY)?
            .get_item(0)?;
        assert!(first.get_item("agent_id")?.eq(AUTHOR)?);
        assert!(first.get_item("agent_name")?.eq("Recon Agent")?);
        assert!(tool
            .getattr("description")?
            .contains("update_vulnerability_report")?);
        Ok(())
    })
}
