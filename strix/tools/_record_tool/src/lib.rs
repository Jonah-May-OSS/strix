//! Give the SDK a typed bound method for a native record dispatcher.
//! The SDK continues to own validation, timeout policy and error handling.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyString, PyTuple},
};

type Obj<'p> = Bound<'p, PyAny>;

#[pyclass(dict, module = "strix.tools._record_tool")]
struct Handler {
    name: String,
    signature: Py<PyAny>,
}
#[pymethods]
impl Handler {
    #[pyo3(signature=(dispatch, *args, **kwargs))]
    fn __call__<'p>(
        &self,
        dispatch: &Obj<'p>,
        args: &Bound<'p, PyTuple>,
        kwargs: Option<&Bound<'p, PyDict>>,
    ) -> PyResult<Obj<'p>> {
        let py = dispatch.py();
        let bound = self.signature.bind(py).call_method("bind", args, kwargs)?;
        bound.call_method0("apply_defaults")?;
        let fields = bound.getattr("arguments")?;
        let context = fields.call_method1("pop", ("ctx",))?;
        let value = dispatch.call1((&self.name, context, fields))?;
        if !value.is_instance_of::<PyString>() {
            return Ok(value);
        }
        // Local in-memory operations complete synchronously. Keep them on
        // the current task, without scheduling a worker for an existing value.
        let ready = py
            .import("asyncio")?
            .call_method0("get_running_loop")?
            .call_method0("create_future")?;
        ready.call_method1("set_result", (value,))?;
        Ok(ready)
    }
}

#[pyfunction(signature=(name,doc,fields,dispatch,*,timeout=Some(30),strict=true))]
fn record_tool<'p>(
    name: &str,
    doc: &str,
    fields: &Bound<'p, PyList>,
    dispatch: &Obj<'p>,
    timeout: Option<u32>,
    strict: bool,
) -> PyResult<Obj<'p>> {
    let py = fields.py();
    let sdk = py.import("agents")?;
    let inspect = py.import("inspect")?;
    let parameter = inspect.getattr("Parameter")?;
    let kind = parameter.getattr("POSITIONAL_OR_KEYWORD")?;
    let annotations = PyDict::new(py);
    let params = PyList::empty(py);
    let push = |key: &str, hint: Obj<'p>, default: Obj<'p>| -> PyResult<()> {
        let opts = PyDict::new(py);
        opts.set_item("annotation", &hint)?;
        opts.set_item("default", default)?;
        annotations.set_item(key, hint)?;
        params.append(parameter.call((key, &kind), Some(&opts))?)
    };
    push(
        "ctx",
        sdk.getattr("RunContextWrapper")?,
        parameter.getattr("empty")?,
    )?;
    for field in fields.iter() {
        let (key, hint, default) = field.extract::<(String, Obj<'_>, Obj<'_>)>()?;
        push(&key, hint, default)?;
    }
    let text = py.get_type::<PyString>();
    annotations.set_item("return", &text)?;
    let opts = PyDict::new(py);
    opts.set_item("return_annotation", text)?;
    let signature = inspect.getattr("Signature")?;
    let public = signature.call((&params,), Some(&opts))?;
    let handler = Bound::new(
        py,
        Handler {
            name: name.into(),
            signature: public.unbind(),
        },
    )?;
    handler.setattr("__name__", name)?;
    handler.setattr("__qualname__", name)?;
    handler.setattr("__doc__", doc)?;
    handler.setattr("__annotations__", annotations)?;
    // inspect removes the receiver of a bound method. Retain the original
    // public signature separately for binding the SDK-supplied arguments.
    params.insert(0, parameter.call1(("dispatch", kind))?)?;
    handler.setattr("__signature__", signature.call((params,), Some(&opts))?)?;
    inspect.call_method1("markcoroutinefunction", (&handler,))?;
    let method = py
        .import("types")?
        .call_method1("MethodType", (handler, dispatch))?;
    let options = PyDict::new(py);
    options.set_item("timeout", timeout)?;
    options.set_item("strict_mode", strict)?;
    sdk.call_method("function_tool", (method,), Some(&options))
}

#[pymodule(gil_used = true)]
fn _record_tool(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(record_tool, m)?)
}
