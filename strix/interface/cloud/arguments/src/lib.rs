//! Keep argparse's grammar and translate usage errors into the CLI contract.
#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;
mod admin;
mod options;
#[path = "../../../shared/schema.rs"]
mod records;
mod schema;
use options::{
    build_parser, collect, common_parser, format_path, resolve, validate_body, validated_fields,
};

#[pyfunction]
fn error(parser: &Bound<'_, PyAny>, message: &str) -> PyResult<()> {
    let py = parser.py();
    let http = py.import("strix.interface.cloud.http")?;
    let options = PyDict::new(py);
    options.set_item("exit_code", http.getattr("EXIT_USAGE")?)?;
    let prog = parser.getattr("prog")?;
    let exc = http.call_method(
        "CloudError",
        (format!("invalid arguments for {prog}: {message}"),),
        Some(&options),
    )?;
    Err(PyErr::from_value(exc))
}

#[pymodule(gil_used = true)]
fn arguments(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let base = py.import("argparse")?.getattr("ArgumentParser")?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", "strix.interface.cloud.arguments")?;
    // Built-in functions do not bind the instance like Python methods.
    let method = py
        .import("functools")?
        .call_method1("partialmethod", (wrap_pyfunction!(error, m)?,))?;
    attrs.set_item("error", method)?;
    let parser = py
        .import("builtins")?
        .call_method1("type", ("CloudArgumentParser", (base,), attrs))?;
    m.add("CloudArgumentParser", parser)?;
    schema::register(m)?;
    admin::register(m)?;
    export!(
        m,
        build_parser,
        format_path,
        validated_fields,
        collect,
        common_parser,
        resolve,
        validate_body
    )
}

#[test]
fn invalid_input_raises_usage_error_instead_of_exiting() -> PyResult<()> {
    Python::attach(|py| {
        let module = PyModule::new(py, "arguments")?;
        arguments(&module)?;
        let args = PyDict::new(py);
        args.set_item("prog", "sample")?;
        let parser = module.call_method("CloudArgumentParser", (), Some(&args))?;
        let err = parser
            .call_method1("parse_args", (vec!["--invalid"],))
            .unwrap_err();
        let http = py.import("strix.interface.cloud.http")?;
        assert!(err.is_instance(py, &http.getattr("CloudError")?));
        assert!(err
            .value(py)
            .getattr("exit_code")?
            .eq(http.getattr("EXIT_USAGE")?)?);
        assert!(err
            .value(py)
            .str()?
            .contains("invalid arguments for sample:")?);
        Ok(())
    })
}
