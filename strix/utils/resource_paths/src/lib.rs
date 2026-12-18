#[macro_use]
#[path = "../../../interface/shared/api.rs"]
mod api;
use api::*;

use pyo3::types::PyTuple;

fn resource_root<'p>(py: Python<'p>, frozen: &Obj<'p>, file: &Obj<'p>) -> PyResult<Obj<'p>> {
    let path = py.import("pathlib")?.getattr("Path")?;
    if frozen.is_truthy()? {
        let root = path.call1((frozen, "strix"))?;
        if root.call_method0("exists")?.is_truthy()? {
            return Ok(root);
        }
    }
    // This extension is installed as strix/utils/resource_paths/__init__.*.
    path.call1((file,))?
        .call_method0("resolve")?
        .getattr("parents")?
        .get_item(2)
}

#[pyfunction(pass_module,signature=(*parts))]
fn get_strix_resource_path<'p>(m: &Module<'p>, parts: &Bound<'p, PyTuple>) -> PyResult<Obj<'p>> {
    let py = m.py();
    let frozen = attr(py.import("sys")?.as_any(), "_MEIPASS")?;
    resource_root(py, &frozen, &m.getattr("__file__")?)?.call_method1("joinpath", parts)
}

#[pymodule(gil_used = true)]
fn resource_paths(m: &Module<'_>) -> PyResult<()> {
    export!(m, get_strix_resource_path)
}

#[test]
fn frozen_tree_or_installed_fallback() -> PyResult<()> {
    Python::attach(|py| {
        let tmp = py.import("tempfile")?.call_method0("TemporaryDirectory")?;
        let root = py
            .import("pathlib")?
            .call_method1("Path", (tmp.getattr("name")?,))?;
        let file = root.call_method1(
            "joinpath",
            (
                "installed",
                "strix",
                "utils",
                "resource_paths",
                "__init__.pyd",
            ),
        )?;
        let installed = root.call_method1("joinpath", ("installed", "strix"))?;
        assert!(resource_root(py, &root, &file)?.eq(installed)?);
        let frozen = root.call_method1("joinpath", ("strix",))?;
        frozen.call_method0("mkdir")?;
        assert!(resource_root(py, &root, &file)?.eq(frozen)?);
        tmp.call_method0("cleanup")?;
        Ok(())
    })
}
