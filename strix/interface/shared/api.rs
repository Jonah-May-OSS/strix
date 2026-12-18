//! Small binding helpers shared by the separately loaded CLI extensions.
#![allow(dead_code, unused_macros, unused_imports)]
pub use pyo3::{
    exceptions::{
        PyEOFError, PyException, PyFileNotFoundError, PyKeyboardInterrupt, PyOSError, PySystemExit,
        PyValueError,
    },
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyString},
};
pub type Obj<'a> = Bound<'a, PyAny>;
pub type Map<'a> = Bound<'a, PyDict>;
pub type Module<'a> = Bound<'a, PyModule>;

macro_rules! kw {
    ($py:expr, $($key:literal => $value:expr),+ $(,)?) => {{
        let fields = PyDict::new($py);
        $(fields.set_item($key, $value)?;)+
        fields
    }}
}

macro_rules! export {
    ($module:expr, $($function:ident),+ $(,)?) => {{
        $($module.add_function(wrap_pyfunction!($function, $module)?)?;)+
        Ok(())
    }}
}

pub fn get<'a>(v: &Obj<'a>, key: &str) -> PyResult<Obj<'a>> {
    v.call_method1("get", (key,))
}
pub fn attr<'a>(v: &Obj<'a>, key: &str) -> PyResult<Obj<'a>> {
    v.py()
        .import("builtins")?
        .call_method1("getattr", (v, key, v.py().None()))
}
pub fn text(v: &Obj<'_>) -> PyResult<String> {
    v.str()?.extract()
}
pub fn field(v: &Obj<'_>, key: &str) -> PyResult<String> {
    let item = get(v, key)?;
    if item.is_truthy()? {
        text(&item)
    } else {
        Ok(String::new())
    }
}
pub fn clean(v: &Obj<'_>) -> PyResult<String> {
    terminal(v.py())?
        .call_method1("sanitize_terminal_text", (v,))?
        .extract()
}
pub fn markup(v: &Obj<'_>) -> PyResult<String> {
    terminal(v.py())?
        .call_method1("terminal_markup", (v,))?
        .extract()
}
pub fn mark(py: Python<'_>, v: &str) -> PyResult<String> {
    markup(&PyString::new(py, v))
}
pub fn terminal(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.terminal_text")
}
pub fn native(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.viewer.native")
}
pub fn http(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.cloud.http")
}
pub fn console(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("rich.console")?.call_method0("Console")
}
pub fn say(c: &Obj<'_>, s: &str) -> PyResult<()> {
    c.call_method1("print", (s,))?;
    Ok(())
}
pub fn input(c: &Obj<'_>, s: &str) -> PyResult<String> {
    c.call_method1("input", (s,))?
        .call_method0("strip")?
        .extract()
}
pub fn tty(py: Python<'_>, stream: &str) -> PyResult<bool> {
    py.import("sys")?
        .getattr(stream)?
        .call_method0("isatty")?
        .is_truthy()
}
pub fn env<'p>(py: Python<'p>, key: &str) -> PyResult<Obj<'p>> {
    py.import("os")?.call_method1("getenv", (key,))
}
pub fn private_path<'p>(py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
    py.import("pathlib")?
        .getattr("Path")?
        .call_method0("home")?
        .call_method1("joinpath", (".strix", name))
}
pub fn json_mode(py: Python<'_>, flag: bool) -> PyResult<bool> {
    Ok(flag || !tty(py, "stdout")?)
}
pub fn emit(c: &Obj<'_>, v: &Obj<'_>, json: bool) -> PyResult<()> {
    let py = c.py();
    py.import("strix.interface.cloud.render")?.call_method(
        "emit",
        (c, v),
        Some(&kw!(py,"as_json"=>json)),
    )?;
    Ok(())
}
pub fn browser(py: Python<'_>, url: &str) -> PyResult<()> {
    if let Err(e) = py.import("webbrowser")?.call_method1("open", (url,)) {
        if !e.is_instance_of::<PyException>(py) {
            return Err(e);
        }
    }
    Ok(())
}
pub fn configure(a: &Obj<'_>) -> PyResult<bool> {
    let py = a.py();
    let token = a.getattr("token")?;
    let external = !token.is_none()
        || py
            .import("os")?
            .call_method1("getenv", ("STRIX_API_TOKEN", ""))?
            .call_method0("strip")?
            .is_truthy()?;
    http(py)?.call_method("configure",(),Some(&kw!(py,"base_url"=>a.getattr("app_url")?,"timeout"=>a.getattr("timeout")?,"token_override"=>token.is_truthy()?,"workspace_id"=>a.getattr("workspace_id")?)))?;
    Ok(external)
}
pub fn cloud_error(py: Python<'_>, message: &str) -> PyResult<PyErr> {
    Ok(PyErr::from_value(
        http(py)?.call_method1("CloudError", (message,))?,
    ))
}
pub fn cloud_failure(c: &Obj<'_>, e: PyErr, json: bool, dedupe: bool) -> PyResult<i32> {
    let py = c.py();
    let value = e.value(py);
    if e.is_instance_of::<PySystemExit>(py) {
        return Ok(value.getattr("code")?.extract().unwrap_or(2));
    }
    if !e.is_instance(py, &http(py)?.getattr("CloudError")?) {
        return Err(e);
    }
    if json {
        let raw = value.getattr("payload")?;
        let data = if let Ok(d) = raw.cast::<PyDict>() {
            d.copy()?
        } else {
            PyDict::new(py)
        };
        data.set_item("error", value.str()?)?;
        if dedupe && get(&data, "detail")?.eq(value.str()?)? {
            data.del_item("detail")?;
        }
        emit(c, &data, true)?;
    } else {
        say(c, &format!("[red]Error:[/] {}", markup(value)?))?;
    }
    value.getattr("exit_code")?.extract()
}
pub fn cloud_parser<'p>(
    py: Python<'p>,
    prog: &str,
    description: Option<&str>,
) -> PyResult<Obj<'p>> {
    py.import("strix.interface.cloud.arguments")?.call_method(
        "CloudArgumentParser",
        (),
        Some(&kw!(py,"prog"=>prog,"description"=>description)),
    )
}
pub fn records<'p>(value: &Obj<'p>) -> Vec<Obj<'p>> {
    value
        .cast::<PyList>()
        .map(|l| l.iter().filter(|v| v.is_instance_of::<PyDict>()).collect())
        .unwrap_or_default()
}
pub fn fold(py: Python<'_>, s: &str) -> PyResult<String> {
    PyString::new(py, s).call_method0("casefold")?.extract()
}
