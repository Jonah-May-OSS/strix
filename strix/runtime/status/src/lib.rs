//! Type contract for startup phase reporting.
use pyo3::{
    prelude::*,
    types::{PyList, PyString},
};

#[pymodule(gil_used = true)]
fn status(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let args = PyList::new(py, [py.get_type::<PyString>()])?;
    let callable = py.import("collections.abc")?.getattr("Callable")?;
    m.add("StatusSink", callable.get_item((args, py.None()))?)
}
