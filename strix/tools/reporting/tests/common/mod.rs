//! Each integration test owns a temporary run and restores the previous report state.
use pyo3::prelude::*;
use std::sync::Mutex;
pub type Obj<'p> = Bound<'p, PyAny>;
pub struct Run<'p> {
    pub state: Obj<'p>,
    pub tools: Bound<'p, PyModule>,
    pub api: Bound<'p, PyModule>,
    previous: Obj<'p>,
    temp: Obj<'p>,
}
impl Drop for Run<'_> {
    fn drop(&mut self) {
        let _ = self
            .api
            .call_method1("set_global_report_state", (&self.previous,));
        let _ = self.temp.call_method0("cleanup");
    }
}

pub fn run(test: impl FnOnce(&Run<'_>) -> PyResult<()>) -> PyResult<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    Python::attach(|py| {
        let api = py.import("strix.report.state")?;
        let previous = api.call_method0("get_global_report_state")?;
        let tools = py.import("strix.tools.reporting.tool")?;
        let state = api.call_method1("ReportState", ("test-run",))?;
        let temp = py.import("tempfile")?.call_method0("TemporaryDirectory")?;
        let path = py
            .import("pathlib")?
            .call_method1("Path", (temp.getattr("name")?,))?;
        state.setattr("_run_dir", path)?;
        api.call_method1("set_global_report_state", (&state,))?;
        let r = Run {
            state,
            tools,
            api,
            previous,
            temp,
        };
        test(&r)
    })
}
