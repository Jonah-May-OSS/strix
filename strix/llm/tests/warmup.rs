use pyo3::{prelude::*, types::PyTuple};

#[test]
fn first_start_owns_the_worker_and_failed_imports_do_not_stop_it() -> PyResult<()> {
    Python::attach(|py| {
        let warmup = py.import("strix.llm.warmup")?;
        warmup.call_method0("wait_for_import_warmup")?;
        let modules = py.import("sys")?.getattr("modules")?;
        let marker = "__hello__";
        assert!(!modules.contains(marker)?);
        let names = PyTuple::new(py, ["strix_missing_module_for_test", marker])?;
        let thread = warmup.call_method1("start_import_warmup", (names,))?;
        assert!(thread.getattr("daemon")?.is_truthy()?);
        assert!(thread.getattr("name")?.eq("strix-import-warmup")?);
        warmup.call_method0("wait_for_import_warmup")?;
        assert!(modules.contains(marker)?);
        assert!(!thread.call_method0("is_alive")?.is_truthy()?);
        let again = warmup.call_method1("start_import_warmup", (PyTuple::empty(py),))?;
        assert!(again.is(&thread));
        Ok(())
    })
}
