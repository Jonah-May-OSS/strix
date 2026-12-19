//! Report finalization. Check the caller before persisting the narrative,
//! and only publish completion after the worker has returned successfully.
#[path = "../../../await_sdk.rs"]
mod await_sdk;
use await_sdk::wait;
use pyo3::{
    prelude::*,
    types::{PyDict, PyString},
};

type Object = Py<PyAny>;
type Obj<'p> = Bound<'p, PyAny>;

fn json(value: &Obj<'_>) -> PyResult<String> {
    let py = value.py();
    let opts = PyDict::new(py);
    opts.set_item("ensure_ascii", false)?;
    opts.set_item("default", py.get_type::<PyString>())?;
    py.import("json")?
        .call_method("dumps", (value,), Some(&opts))?
        .extract()
}

fn active_message(active: &Obj<'_>) -> PyResult<String> {
    let data = PyDict::new(active.py());
    data.set_item("success", false)?;
    data.set_item("scan_completed", false)?;
    data.set_item("error","Cannot finish scan while child agents are still active. Wait for completion, send them finish instructions, or stop them first")?;
    data.set_item("active_agents", active)?;
    json(&data)
}

#[pyfunction]
async fn _finish(_name: String, ctx: Object, sections: Py<PyDict>) -> PyResult<String> {
    let (coordinator, me, check) = Python::attach(|py| -> PyResult<_> {
        let raw = ctx.bind(py).getattr("context")?;
        let empty = PyDict::new(py);
        let inner = raw.cast::<PyDict>().unwrap_or(&empty);
        let owner = py
            .import("strix.core.agents")?
            .call_method1("coordinator_from_context", (inner,))?;
        let me = inner.call_method1("get", ("agent_id",))?;
        let parent = inner.call_method1("get", ("parent_id",))?;
        let check = !owner.is_none() && parent.is_none() && !me.is_none();
        sections.bind(py).set_item("parent_id", parent)?;
        Ok((owner.unbind(), me.unbind(), check))
    })?;
    if check {
        let query =
            Python::attach(|py| coordinator.call_method1(py, "active_agents_except", (&me,)))?;
        let active = wait(query).await?;
        let blocked = Python::attach(|py| -> PyResult<_> {
            if active.bind(py).is_truthy()?
                && !coordinator
                    .bind(py)
                    .getattr("reserve_stopped")?
                    .is_truthy()?
            {
                return active_message(active.bind(py)).map(Some);
            }
            Ok(None)
        })?;
        if let Some(message) = blocked {
            return Ok(message);
        }
    }
    let snapshot = Python::attach(|py| -> PyResult<_> {
        if coordinator.is_none(py) {
            Ok(None)
        } else {
            coordinator.call_method0(py, "snapshot").map(Some)
        }
    })?;
    let graph = match snapshot {
        Some(op) => wait(op).await?,
        None => Python::attach(|py| PyDict::new(py).into_any().unbind()),
    };
    let save = Python::attach(|py| -> PyResult<_> {
        let opts = sections.bind(py);
        opts.set_item("agent_graph", graph)?;
        let save = py
            .import("strix.report.metadata")?
            .getattr("finish_report")?;
        py.import("asyncio")?
            .call_method("to_thread", (save,), Some(opts))
            .map(Bound::unbind)
    })?;
    let result = wait(save).await?;
    let update = Python::attach(|py| -> PyResult<_> {
        let data = result.bind(py);
        if data.call_method1("get", ("success",))?.is_truthy()?
            && data.call_method1("get", ("scan_completed",))?.is_truthy()?
            && !coordinator.is_none(py)
            && me.bind(py).is_instance_of::<PyString>()
        {
            return coordinator
                .call_method1(py, "set_status", (me, "completed"))
                .map(Some);
        }
        Ok(None)
    })?;
    if let Some(op) = update {
        wait(op).await?;
    }
    Python::attach(|py| json(result.bind(py)))
}

#[pymodule(gil_used = true)]
fn finish(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let name = "strix.tools.finish.tool";
    let m = PyModule::new(py, name)?;
    m.setattr("__package__", "strix.tools.finish")?;
    let metadata = py.import("strix.report.metadata")?;
    m.add("_coverage_summary", metadata.getattr("coverage_summary")?)?;
    m.add("_do_finish", metadata.getattr("finish_report")?)?;
    m.add_function(wrap_pyfunction!(_finish, &m)?)?;
    m.add(
        "finish_scan",
        metadata.call_method1("report_tool", ("finish_scan", m.getattr("_finish")?))?,
    )?;
    parent.add("tool", &m)?;
    py.import("sys")?.getattr("modules")?.set_item(name, m)
}

#[test]
fn completion_refusal_includes_unfinished_rows() -> PyResult<()> {
    Python::attach(|py| {
        let active = pyo3::types::PyList::new(py, ["demo"])?;
        let data = py
            .import("json")?
            .call_method1("loads", (active_message(&active)?,))?;
        assert!(!data.get_item("scan_completed")?.is_truthy()?);
        assert!(data.get_item("active_agents")?.eq(active)?);
        Ok(())
    })
}
