#[macro_use]
#[path = "../../shared/api.rs"]
mod api;
use api::*;

use pyo3::types::{PyBool, PyInt};
pyo3::create_exception!(
    resume_picker,
    PickerUnavailableError,
    pyo3::exceptions::PyRuntimeError
);

fn summary_type(py: Python<'_>) -> PyResult<Obj<'_>> {
    let fields = PyList::empty(py);
    let string = py.get_type::<PyString>();
    for name in ["run_name", "target", "started_at", "ended_at", "status"] {
        fields.append((name, &string))?;
    }
    fields.append(("findings", py.get_type::<PyInt>()))?;
    fields.append(("resumable", py.get_type::<PyBool>()))?;
    fields.append(("title", string, ""))?;
    py.import("dataclasses")?.call_method("make_dataclass",("RunSummary",fields),Some(&kw!(py,"frozen"=>true,"namespace"=>kw!(py,"__module__"=>"strix.interface.resume_picker"))))
}

#[pyfunction(pass_module,signature=(*,cwd=None))]
fn list_run_summaries<'p>(m: &Module<'p>, cwd: Option<&Obj<'p>>) -> PyResult<Bound<'p, PyList>> {
    let py = m.py();
    let dir = py.import("strix.core.paths")?.call_method(
        "runs_base_dir",
        (),
        Some(&kw!(py,"cwd"=>cwd)),
    )?;
    let raw = m.call_method1("saved_data", (dir, "summaries"))?;
    let rows = py.import("json")?.call_method1("loads", (raw,))?;
    let result = PyList::empty(py);
    let summary = m.getattr("RunSummary")?;
    for row in rows.try_iter()? {
        result.append(summary.call((), Some(row?.cast::<PyDict>()?))?)?;
    }
    Ok(result)
}

fn selection<'p>(runs: &Bound<'p, PyList>, index: &Obj<'p>) -> PyResult<Obj<'p>> {
    if index.is_none() {
        return Ok(index.clone());
    }
    // bool is a subclass of int, but is never a picker index.
    if index.is_exact_instance_of::<PyInt>() {
        if let Ok(i) = index.extract::<usize>() {
            if i < runs.len() {
                let row = runs.get_item(i)?;
                if row.getattr("resumable")?.is_truthy()? {
                    return Ok(row);
                }
            }
        }
    }
    Err(PickerUnavailableError::new_err(
        "Invalid saved run selection",
    ))
}

#[pyfunction(pass_module,signature=(runs,*,runs_dir))]
fn pick_run<'p>(m: &Module<'p>, runs: &Bound<'p, PyList>, runs_dir: &str) -> PyResult<Obj<'p>> {
    let py = m.py();
    if !tty(py, "stdin")? || !tty(py, "stdout")? {
        return Err(PickerUnavailableError::new_err(
            "--resume needs a run name when there is no interactive terminal",
        ));
    }
    let binary = m.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        return Err(PickerUnavailableError::new_err(
            "Install strix-report or set STRIX_REPORT_BIN",
        ));
    }
    let rows = PyList::empty(py);
    for row in runs.iter() {
        rows.append(row.getattr("__dict__")?)?;
    }
    let json = py.import("json")?;
    let payload = json.call_method1("dumps", (kw!(py,"runs_dir"=>runs_dir,"runs"=>rows),))?;
    let sp = py.import("subprocess")?;
    // Keep stdout attached to the terminal. Only stderr carries the private reply.
    let reply = (|| {
        let result=sp.call_method("run",([text(&binary)?,"history-picker".to_owned()],),Some(&kw!(py,"input"=>payload.call_method0("encode")?,"stderr"=>sp.getattr("PIPE")?,"check"=>true)))?;
        json.call_method1("loads", (result.getattr("stderr")?,))
    })();
    match reply {
        Ok(index) => selection(runs, &index),
        Err(e) if e.is_instance_of::<PyKeyboardInterrupt>(py) => Ok(py.None().into_bound(py)),
        Err(e)
            if e.is_instance_of::<PyOSError>(py)
                || e.is_instance_of::<PyValueError>(py)
                || e.is_instance(py, &sp.getattr("SubprocessError")?) =>
        {
            let error = PickerUnavailableError::new_err("Unable to display the saved runs");
            error.set_cause(py, Some(e));
            Err(error)
        }
        Err(e) => Err(e),
    }
}

#[pymodule(gil_used = true)]
fn resume_picker(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add(
        "PickerUnavailableError",
        py.get_type::<PickerUnavailableError>(),
    )?;
    m.add("RunSummary", summary_type(py)?)?;
    let viewer = native(py)?;
    for key in ["saved_data", "executable"] {
        m.add(key, viewer.getattr(key)?)?
    }
    export!(m, list_run_summaries, pick_run)
}

#[test]
fn picker_protocol() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "picker")?;
        let sys = py.import("sys")?;
        let sp = py.import("subprocess")?;
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let stream = mock.call0()?;
        let input = sys.getattr("stdin")?;
        let output = sys.getattr("stdout")?;
        let run = sp.getattr("run")?;
        sys.setattr("stdin", &stream)?;
        sys.setattr("stdout", &stream)?;
        let worker = mock.call0()?;
        sp.setattr("run", &worker)?;
        let result = (|| {
            let runs = PyList::empty(py);
            let summary = summary_type(py)?;
            for valid in [true, false] {
                runs.append(summary.call1(("name", "", "", "", "completed", 0, valid))?)?;
            }
            let pick = || pick_run(&m, &runs, "strix_runs");
            stream.getattr("isatty")?.setattr("return_value", false)?;
            assert!(pick()
                .unwrap_err()
                .to_string()
                .contains("interactive terminal"));
            stream.getattr("isatty")?.setattr("return_value", true)?;
            m.add(
                "executable",
                mock.call((), Some(&kw!(py,"return_value"=>"test")))?,
            )?;
            let reply = worker.getattr("return_value")?;
            for value in [
                "-1",
                "2",
                "true",
                "1",
                "bad",
                "0.0",
                "99999999999999999999999999",
            ] {
                reply.setattr("stderr", value)?;
                assert!(pick()
                    .unwrap_err()
                    .is_instance_of::<PickerUnavailableError>(py));
            }
            reply.setattr("stderr", "0")?;
            assert!(pick()?.is(&runs.get_item(0)?));
            reply.setattr("stderr", "null")?;
            assert!(pick()?.is_none());
            worker.setattr("side_effect", py.get_type::<PyKeyboardInterrupt>())?;
            assert!(pick()?.is_none());
            Ok(())
        })();
        sys.setattr("stdin", input)?;
        sys.setattr("stdout", output)?;
        sp.setattr("run", run)?;
        result
    })
}
