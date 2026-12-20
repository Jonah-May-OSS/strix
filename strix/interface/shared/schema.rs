//! Standard dataclass construction for native records exposed to Python.
use super::api::*;
use pyo3::types::PyTuple;

#[allow(dead_code)]
pub(super) enum Default {
    FreshDict,
    Required,
    Empty,
    False,
    Null,
    Kind,
    Params,
}

pub(super) fn record<'p>(
    py: Python<'p>,
    options: &Map<'p>,
    name: &str,
    fields: &[(&str, &str, Default)],
) -> PyResult<Obj<'p>> {
    let dc = py.import("dataclasses")?;
    let schema = PyList::empty(py);
    for &(field, annotation, ref default) in fields {
        let value = match default {
            Default::Required => {
                schema.append((field, annotation))?;
                continue;
            }
            Default::FreshDict => {
                let spec = dc.call_method(
                    "field",
                    (),
                    Some(&kw!(py,"default_factory"=>py.get_type::<PyDict>())),
                )?;
                schema.append((field, annotation, spec))?;
                continue;
            }
            Default::Empty => PyString::new(py, "").into_any(),
            Default::False => false.into_pyobject(py)?.to_owned().into_any(),
            Default::Null => py.None().into_bound(py),
            Default::Kind => PyString::new(py, "str").into_any(),
            Default::Params => PyTuple::empty(py).into_any(),
        };
        let spec = dc.call_method("field", (), Some(&kw!(py,"default"=>value)))?;
        schema.append((field, annotation, spec))?;
    }
    // During extension initialization the public re-exporting module may
    // not exist yet. Dataclasses looks for ClassVar and InitVar aliases in
    // sys.modules even for simple string annotations. These schemas contain
    // only ordinary fields, so build in the helper's namespace in that case.
    let module = options.get_item("module")?.expect("record module");
    if py.import("sys")?.getattr("modules")?.contains(&module)? {
        return dc.call_method("make_dataclass", (name, schema), Some(options));
    }
    let local = options.copy()?;
    local.set_item("module", dc.name()?)?;
    let class = dc.call_method("make_dataclass", (name, schema), Some(&local))?;
    class.setattr("__module__", module)?;
    Ok(class)
}
