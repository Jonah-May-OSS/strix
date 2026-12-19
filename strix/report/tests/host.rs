//! Exercise the installed extension with the real worker. All assertions and
//! fixture construction live here. Python objects stand in for SDK callers.
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyTuple};
use serde_json::{json, Value};
use std::{fs, path::Path, sync::Mutex};
type Obj<'p> = Bound<'p, PyAny>;

macro_rules! kw {
    ($py:expr,$($key:expr=>$value:expr),* $(,)?)=>{{
        let dict=PyDict::new($py);
        $(dict.set_item($key,$value)?;)*
        dict
    }}
}
fn obj(py: Python<'_>, v: Value) -> PyResult<Obj<'_>> {
    py.import("json")?.call_method1("loads", (v.to_string(),))
}
fn value(v: &Obj<'_>) -> PyResult<Value> {
    let text = v
        .py()
        .import("json")?
        .call_method1("dumps", (v,))?
        .extract::<String>()?;
    Ok(serde_json::from_str(&text).unwrap())
}
fn file(dir: &Path, name: &str) -> Value {
    serde_json::from_slice(&fs::read(dir.join(name)).unwrap()).unwrap()
}
fn host(test: impl FnOnce(Python<'_>, &Path) -> PyResult<()>) {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    Python::attach(|py| {
        let result = test(py, dir.path());
        if let Err(e) = result {
            e.print(py);
            panic!("report binding failed");
        }
    })
}
fn state<'p>(py: Python<'p>, dir: &Path) -> PyResult<Obj<'p>> {
    let state = py
        .import("strix.report.state")?
        .getattr("ReportState")?
        .call1(("test",))?;
    state.setattr(
        "_run_dir",
        py.import("pathlib")?.getattr("Path")?.call1((dir,))?,
    )?;
    Ok(state)
}
fn restart(py: Python<'_>) -> PyResult<()> {
    py.import("strix.report.writer")?
        .getattr("_records")?
        .call_method0("close")?;
    Ok(())
}

struct Patch<'p>(Obj<'p>, String, Obj<'p>);
impl Drop for Patch<'_> {
    fn drop(&mut self) {
        self.0.setattr(&self.1, &self.2).unwrap();
    }
}
fn replace<'p>(target: &Obj<'p>, name: &str, new: &Obj<'p>) -> PyResult<Patch<'p>> {
    let original = target.getattr(name)?;
    target.setattr(name, new)?;
    Ok(Patch(target.clone(), name.into(), original))
}
fn mock<'p>(py: Python<'p>, kwargs: &Bound<'p, PyDict>) -> PyResult<Obj<'p>> {
    py.import("unittest.mock")?
        .getattr("Mock")?
        .call((), Some(kwargs))
}
fn monitor<'p>(target: &Obj<'p>, name: &str) -> PyResult<(Patch<'p>, Obj<'p>)> {
    let py = target.py();
    let spy = mock(py, &kw!(py, "wraps" => target.getattr(name)?))?;
    Ok((replace(target, name, &spy)?, spy))
}
fn broken<'p>(py: Python<'p>) -> PyResult<Obj<'p>> {
    mock(
        py,
        &kw!(py, "side_effect" => py.get_type::<pyo3::exceptions::PyOSError>()),
    )
}
fn path<'p>(py: Python<'p>, dir: &Path) -> PyResult<Obj<'p>> {
    py.import("pathlib")?.getattr("Path")?.call1((dir,))
}
fn calls(spy: &Obj<'_>) -> PyResult<Vec<Vec<u8>>> {
    spy.getattr("call_args_list")?
        .try_iter()?
        .map(|call| call?.getattr("args")?.get_item(1)?.extract())
        .collect()
}
fn ledger(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("strix.report.usage")?
        .getattr("LLMUsageLedger")?
        .call0()
}
fn usage(py: Python<'_>, count: u64) -> PyResult<Obj<'_>> {
    py.import("agents.usage")?.getattr("Usage")?.call(
        (),
        Some(
            &kw!(py, "requests" => 1, "input_tokens" => count, "output_tokens" => 3, "total_tokens" => count+3),
        ),
    )
}
fn fixture(py: Python<'_>) -> PyResult<Obj<'_>> {
    obj(
        py,
        json!({"id":"vuln-0001","title":"Example","severity":"high","timestamp":"2026-07-02 10:00:00 UTC"}),
    )
}
fn callback_row<'p>(py: Python<'p>, root: &Obj<'p>) -> PyResult<Obj<'p>> {
    let receipts = py
        .import("strix.report.pricing")?
        .getattr("StreamReceipts")?
        .call0()?;
    receipts.call_method(
        "remember",
        (py.None(), root, "p".repeat(900)),
        Some(&kw!(py, "agent_id" => "a", "block" => 128)),
    )
}

fn fixed<'p>(target: &Obj<'p>, name: &str, v: &Obj<'p>) -> PyResult<Patch<'p>> {
    let py = target.py();
    replace(target, name, &mock(py, &kw!(py, "return_value" => v))?)
}
fn tokens<'p>(ledger: &Obj<'p>, id: &str, count: u64, model: &str) -> PyResult<()> {
    let py = ledger.py();
    ledger.call_method(
        "record",
        (),
        Some(&kw!(py, "agent_id" => id, "usage" => usage(py,count)?, "model" => model)),
    )?;
    Ok(())
}

fn sdk_update(s: &Obj<'_>) -> PyResult<()> {
    let py = s.py();
    s.call_method(
        "record_sdk_usage",
        (),
        Some(&kw!(py, "agent_id" => "agent", "usage" => usage(py,100)?)),
    )?;
    Ok(())
}

#[path = "host/billing.rs"]
mod billing;

#[path = "host/coverage.rs"]
mod coverage;

#[path = "host/dedupe.rs"]
mod dedupe;

#[path = "host/state.rs"]
mod state;

#[path = "host/usage.rs"]
mod usage;

#[path = "host/writer.rs"]
mod writer;

#[path = "host/terminal.rs"]
mod terminal;
