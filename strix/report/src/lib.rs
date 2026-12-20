//! Native CPython entry point for the reporting worker. The SDK and event
//! loop belong to the embedding process. Report decisions belong to Rust.
use pyo3::{
    exceptions::{PyOSError, PyRuntimeError, PyTypeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyTuple},
};
use serde_json::{json, Value};

type Obj<'p> = Bound<'p, PyAny>;
type Dict<'p> = Bound<'p, PyDict>;

macro_rules! dict {
    ($py:expr, $($k:expr => $v:expr),* $(,)?) => {{
        let d=PyDict::new($py);
        $(d.set_item($k,$v)?;)*
        d
    }}
}

mod completion;
mod coverage;
mod dedupe;
mod measurements;
mod metadata;
mod objects;
mod pricing;
mod state;
mod usage;
mod writer;

fn module<'p>(py: Python<'p>, name: &str) -> PyResult<Bound<'p, PyModule>> {
    py.import(format!("strix.report.{name}"))
}
fn field<'p>(obj: &Obj<'p>, key: &str) -> PyResult<Obj<'p>> {
    let py = obj.py();
    if let Ok(d) = obj.cast::<PyDict>() {
        Ok(d.get_item(key)?.unwrap_or_else(|| py.None().into_bound(py)))
    } else {
        match obj.getattr(key) {
            Err(e) if e.is_instance_of::<pyo3::exceptions::PyAttributeError>(py) => {
                Ok(py.None().into_bound(py))
            }
            other => other,
        }
    }
}
fn string(obj: &Obj<'_>) -> String {
    obj.extract::<String>().unwrap_or_default()
}
fn loads<'p>(py: Python<'p>, data: &[u8]) -> PyResult<Obj<'p>> {
    py.import("json")?
        .call_method1("loads", (PyBytes::new(py, data),))
}
// Keep Python's arbitrary precision integers, Path conversion and non-finite
// number rejection at the boundary. No round trip through f64 for run data.
fn encode(value: &Obj<'_>) -> PyResult<Vec<u8>> {
    let py = value.py();
    let options = dict!(py,
        "ensure_ascii" => false,
        "allow_nan" => false,
        "default" => py.get_type::<pyo3::types::PyString>(),
        "separators" => (",",":"),
    );
    Ok(py
        .import("json")?
        .call_method("dumps", (value,), Some(&options))?
        .extract::<String>()?
        .into_bytes())
}
fn decode(data: &[u8]) -> PyResult<Value> {
    serde_json::from_slice(data)
        .map_err(|e| PyOSError::new_err(format!("Invalid worker JSON: {e}")))
}
fn uuid(py: Python<'_>) -> PyResult<String> {
    py.import("uuid")?
        .call_method0("uuid4")?
        .getattr("hex")?
        .extract()
}
fn now(py: Python<'_>) -> PyResult<u64> {
    py.import("time")?.call_method0("monotonic_ns")?.extract()
}
fn log(py: Python<'_>, level: &str, msg: &str) {
    let _ = py
        .import("logging")
        .and_then(|m| m.call_method1("getLogger", ("strix.report",)))
        .and_then(|l| l.call_method1(level, (msg,)));
}
// Register a package-local finder so importing writer doesn't initialize
// SDK adapters, and importing the package alone doesn't start a pipe.
#[pyclass(frozen)]
struct ReportModules;

#[pymethods]
impl ReportModules {
    #[pyo3(signature=(fullname,target=None))]
    fn find_spec<'p>(
        slf: &Bound<'p, Self>,
        fullname: &str,
        target: Option<&Obj<'p>>,
    ) -> PyResult<Option<Obj<'p>>> {
        let _ = target;
        match fullname.strip_prefix("strix.report.") {
            Some("metadata" | "writer" | "coverage" | "pricing" | "usage" | "state" | "dedupe") => {
                Ok(Some(
                    slf.py()
                        .import("importlib.util")?
                        .call_method1("spec_from_loader", (fullname, slf))?,
                ))
            }
            _ => Ok(None),
        }
    }
    fn create_module(&self, _spec: &Obj<'_>) {}
    fn exec_module(&self, m: &Bound<'_, PyModule>) -> PyResult<()> {
        match m.name()?.to_str()? {
            "strix.report.metadata" => metadata::register(m),
            "strix.report.writer" => writer::register(m),
            "strix.report.coverage" => coverage::register(m),
            "strix.report.pricing" => pricing::register(m),
            "strix.report.usage" => usage::register(m),
            "strix.report.state" => state::register(m),
            "strix.report.dedupe" => dedupe::register(m),
            _ => Err(pyo3::exceptions::PyImportError::new_err(
                "Unknown report module",
            )),
        }
    }
}

#[pyfunction]
fn __getattr__<'p>(py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
    let owner = match name {
        "ReportState" | "get_global_report_state" | "set_global_report_state" => "state",
        "check_duplicate" => "dedupe",
        _ => return Err(pyo3::exceptions::PyAttributeError::new_err(name.to_owned())),
    };
    module(py, owner)?.getattr(name)
}

#[pymodule(gil_used = true)]
pub fn report(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let sys = py.import("sys")?;
    // Use an absolute virtual search path. importlib removes relative
    // entries from its importer cache when caches are invalidated.
    let path = py
        .import("os.path")?
        .call_method1("join", (sys.getattr("prefix")?, "<strix.report>"))?;
    sys.getattr("path_importer_cache")?
        .set_item(&path, Bound::new(py, ReportModules)?)?;
    m.add("__path__", PyList::new(py, [path])?)?;
    m.add(
        "__all__",
        [
            "ReportState",
            "check_duplicate",
            "get_global_report_state",
            "set_global_report_state",
        ],
    )?;
    m.add_function(wrap_pyfunction!(__getattr__, m)?)?;
    Ok(())
}
