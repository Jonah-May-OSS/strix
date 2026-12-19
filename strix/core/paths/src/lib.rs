#[macro_use]
#[path = "../../../interface/shared/api.rs"]
mod api;
use api::*;

const RUNS: &str = "strix_runs";
const STATE: &str = ".state";
const RECORD: &str = "run.json";

#[pyfunction(signature=(*,cwd=None))]
fn runs_base_dir<'p>(py: Python<'p>, cwd: Option<&Obj<'p>>) -> PyResult<Obj<'p>> {
    let root = match cwd {
        Some(p) if p.is_truthy()? => p.clone(),
        _ => py.import("pathlib")?.getattr("Path")?.call_method0("cwd")?,
    };
    root.call_method1("joinpath", (RUNS,))
}

#[pyfunction(signature=(run_name,*,cwd=None))]
fn run_dir_for<'p>(py: Python<'p>, run_name: &Obj<'p>, cwd: Option<&Obj<'p>>) -> PyResult<Obj<'p>> {
    runs_base_dir(py, cwd)?.call_method1("joinpath", (run_name,))
}
#[pyfunction]
fn runtime_state_dir<'p>(run_dir: &Obj<'p>) -> PyResult<Obj<'p>> {
    run_dir.call_method1("joinpath", (STATE,))
}
#[pyfunction]
fn run_record_path<'p>(run_dir: &Obj<'p>) -> PyResult<Obj<'p>> {
    run_dir.call_method1("joinpath", (RECORD,))
}
#[pymodule(gil_used = true)]
fn paths(m: &Module<'_>) -> PyResult<()> {
    m.add("RUNS_DIR_NAME", RUNS)?;
    m.add("RUNTIME_STATE_DIR_NAME", STATE)?;
    m.add("RUN_RECORD_FILENAME", RECORD)?;
    export!(
        m,
        runs_base_dir,
        run_dir_for,
        runtime_state_dir,
        run_record_path
    )
}

#[test]
fn layout_preserves_relative_paths() -> PyResult<()> {
    Python::attach(|py| {
        let path = py.import("pathlib")?.getattr("Path")?;
        let base = path.call1(("relative",))?;
        let run = run_dir_for(py, &PyString::new(py, "café"), Some(&base))?;
        assert!(runtime_state_dir(&run)?.eq(path.call1((
            "relative",
            "strix_runs",
            "café",
            ".state"
        ))?)?);
        assert!(run_record_path(&run)?.eq(path.call1((
            "relative",
            "strix_runs",
            "café",
            "run.json"
        ))?)?);
        assert!(runs_base_dir(py, None)?
            .getattr("parent")?
            .eq(path.call_method0("cwd")?)?);
        Ok(())
    })
}
