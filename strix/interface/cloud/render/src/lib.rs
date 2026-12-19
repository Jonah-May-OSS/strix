//! Render API responses locally. The display worker receives only the
//! metadata and projections defined in projection.rs, never the raw response.
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple},
};
type Obj<'a> = Bound<'a, PyAny>;
type Map<'a> = Bound<'a, PyDict>;
type List<'a> = Bound<'a, PyList>;

macro_rules! kwargs {
    ($py:expr, $($key:literal=>$value:expr),+ $(,)?)=>{{
        let args=PyDict::new($py);
        $(args.set_item($key,$value)?;)+
        args
    }}
}

mod detail;
mod projection;
mod table;
use projection::{_presentation, account_rows, report_rows};

fn policy<'a>(op: &str, args: Map<'a>) -> PyResult<Obj<'a>> {
    args.py()
        .import("strix.interface.cloud.render")?
        .call_method("local_policy", (op,), Some(&args))
}
fn record(v: &Obj<'_>) -> bool {
    v.is_instance_of::<PyDict>()
}
fn list(v: &Obj<'_>) -> bool {
    v.is_instance_of::<PyList>()
}
fn nested(v: &Obj<'_>) -> bool {
    record(v) || list(v)
}
fn string(v: &Obj<'_>) -> bool {
    v.is_instance_of::<PyString>()
}
fn get<'a>(v: &Obj<'a>, k: &str) -> PyResult<Obj<'a>> {
    if record(v) {
        return v.call_method1("get", (k,));
    }
    Ok(v.py().None().into_bound(v.py()))
}
fn literal(s: &Obj<'_>) -> PyResult<String> {
    s.py()
        .import("strix.interface.terminal_text")?
        .call_method1("sanitize_terminal_text", (s,))?
        .extract()
}
fn markup(py: Python<'_>, s: &str) -> PyResult<String> {
    py.import("strix.interface.terminal_text")?
        .call_method1("terminal_markup", (s,))?
        .extract()
}
fn escape(py: Python<'_>, s: &str) -> PyResult<String> {
    py.import("rich.markup")?
        .call_method1("escape", (s,))?
        .extract()
}

struct Display<'a>(&'a Obj<'a>);
impl Display<'_> {
    fn print(&self, s: &str, style: &str) -> PyResult<()> {
        let args = kwargs!(self.0.py(),"markup"=>false);
        if !style.is_empty() {
            args.set_item("style", style)?;
        }
        self.0.call_method("print", (s,), Some(&args))?;
        Ok(())
    }
    fn wrapped(&self, s: &str, markup: bool) -> PyResult<()> {
        self.0.call_method(
            "print",
            (s,),
            Some(&kwargs!(self.0.py(),"soft_wrap"=>true,"markup"=>markup)),
        )?;
        Ok(())
    }
}

#[pyfunction(signature=(*,flag))]
fn json_mode(py: Python<'_>, flag: bool) -> PyResult<bool> {
    Ok(flag
        || !py
            .import("sys")?
            .getattr("stdout")?
            .call_method0("isatty")?
            .is_truthy()?)
}

#[pyfunction(signature=(console,data,*,as_json,row_numbers=false,omit_columns=None,hint=None,view=None,warning=None))]
#[allow(clippy::too_many_arguments)]
fn emit(
    py: Python<'_>,
    console: &Obj<'_>,
    data: &Obj<'_>,
    as_json: bool,
    row_numbers: bool,
    omit_columns: Option<&Obj<'_>>,
    hint: Option<&str>,
    view: Option<&str>,
    warning: Option<&str>,
) -> PyResult<()> {
    let json = |pretty: bool| -> PyResult<Obj<'_>> {
        let args = kwargs!(py,"default"=>py.get_type::<PyString>());
        if pretty {
            args.set_item("indent", 2)?;
        }
        py.import("json")?
            .call_method("dumps", (data,), Some(&args))
    };
    if as_json {
        py.import("sys")?
            .getattr("stdout")?
            .call_method1("write", (format!("{}\n", json(true)?),))?;
        return Ok(());
    }
    if let Some(w) = warning.filter(|v| !v.is_empty()) {
        console.call_method1(
            "print",
            (format!("[bold yellow]Save this now:[/] {}", markup(py, w)?),),
        )?;
    }
    let display = Display(console);
    let (plan, selected) = _presentation(data, view)?;
    let rows = selected.unwrap_or_else(|| PyList::empty(py));
    match plan.get_item("render")?.extract::<String>()?.as_str() {
        "frequency" => display.frequency(&rows, &plan.get_item("activity")?),
        "sections" => display.sections(data, &plan),
        "manifest" => display.manifest(data),
        "analytics" => display.analytics(data, plan.get_item("metric_depth")?.extract()?),
        "envelope" => {
            let item = data
                .get_item(plan.get_item("detail")?)?
                .cast_into::<PyDict>()?
                .copy()?;
            for (k, v) in plan.get_item("defaults")?.cast::<PyDict>()? {
                if !item.call_method1("get", (&k,))?.is_truthy()? {
                    item.set_item(k, v)?;
                }
            }
            for (k, label) in plan.get_item("presence")?.cast::<PyDict>()? {
                item.set_item(
                    label,
                    item.call_method1("pop", (k, py.None()))?.is_truthy()?,
                )?;
            }
            display.detail(&item)
        }
        "table" => {
            let rows = if plan.get_item("special")?.eq("users")? {
                account_rows(rows, &get(data, "auth_checks")?)?
            } else {
                rows
            };
            let rows = report_rows(&plan, rows)?;
            let mut omit = plan.get_item("omit")?.extract::<Vec<String>>()?;
            if let Some(other) = omit_columns {
                for key in other.try_iter()? {
                    omit.push(key?.extract()?);
                }
            }
            omit.sort();
            omit.dedup();
            let guidance = plan.get_item("guidance")?.extract::<Option<String>>()?;
            let numbered = row_numbers && guidance.as_deref().unwrap_or_default().is_empty();
            let hints = [
                guidance,
                plan.get_item("hint")?.extract()?,
                hint.map(String::from),
                plan.get_item("pagination")?.extract()?,
            ];
            let hint = hints
                .iter()
                .flatten()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            display.table(&rows, view.unwrap_or_default(), numbered, omit, &hint, true)
        }
        "text" => display.print(&literal(data)?, ""),
        "detail" => display.detail(data.cast()?),
        "json" => {
            console.call_method1("print_json", (json(false)?,))?;
            Ok(())
        }
        _ => Err(PyValueError::new_err("Unknown display plan")),
    }
}

#[pymodule(gil_used = true)]
fn render(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "local_policy",
        m.py()
            .import("strix.utils.local_policy")?
            .getattr("local_policy")?,
    )?;
    m.add_function(wrap_pyfunction!(json_mode, m)?)?;
    m.add_function(wrap_pyfunction!(emit, m)?)?;
    m.add_function(wrap_pyfunction!(_presentation, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests;
