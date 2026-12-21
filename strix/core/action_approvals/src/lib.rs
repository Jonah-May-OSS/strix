//! Human approval middleware. The review clock is independent of the SDK
//! deadline. Approval is a safeguard alongside sandbox and scope enforcement.
//! Treat all evidence from the agent as untrusted.
use pyo3::{
    exceptions::{PyRuntimeError, PyStopIteration},
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
type Obj<'p> = Bound<'p, PyAny>;
type Module<'p> = Bound<'p, PyModule>;
type Object = Py<PyAny>;
mod disclosure;

fn api(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.core.action_approvals")
}

// Keep evaluate overrideable on a normal Python subclass. Mark the descriptor
// itself as asynchronous so class-level mocks also use an async callable.
#[pyclass(dict)]
struct Evaluate;
#[pymethods]
impl Evaluate {
    fn __get__<'p>(
        slf: &Bound<'p, Self>,
        instance: &Obj<'p>,
        _owner: &Obj<'p>,
    ) -> PyResult<Obj<'p>> {
        if instance.is_none() {
            return Ok(slf.clone().into_any());
        }
        slf.py()
            .import("functools")?
            .call_method1("partial", (slf, instance))
    }
    fn __call__<'p>(&self, judge: &Obj<'p>, state: &Obj<'p>) -> PyResult<Obj<'p>> {
        judge
            .py()
            .import("strix.storage")?
            .call_method1("judge_approval", (judge, state))
    }
}

#[pyfunction]
fn separate_tool_timeout<'p>(tool: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = tool.py();
    let m = api(py)?;
    let original = m
        .getattr("storage")?
        .call_method1("isolate_review_timeout", (tool, m.getattr("FunctionTool")?))?;
    callback(
        py,
        Callback {
            tool: original.unbind(),
            inner: None,
        },
    )
}

// inspect unwraps functools.partial before checking coroutine markers.
// Keep the marker on the actual callable the SDK receives.
#[pyclass(dict)]
struct Callback {
    tool: Object,
    inner: Option<Object>,
}
#[pymethods]
impl Callback {
    fn __call__<'p>(&self, ctx: &Obj<'p>, raw_input: &Obj<'p>) -> PyResult<Obj<'p>> {
        let py = ctx.py();
        if let Some(inner) = &self.inner {
            let wait = ReviewWait {
                tool: Some(self.tool.clone_ref(py)),
                inner: Some(inner.clone_ref(py)),
                ctx: ctx.clone().unbind(),
                raw_input: raw_input.clone().unbind(),
                delegate: None,
                done: false,
            };
            return Ok(Bound::new(py, wait)?.into_any());
        }
        let original = self.tool.bind(py);
        if original.getattr("timeout_seconds")?.is_none() {
            return original.call_method1("on_invoke_tool", (ctx, raw_input));
        }
        let opts = PyDict::new(py);
        opts.set_item("function_tool", original)?;
        opts.set_item("context", ctx)?;
        opts.set_item("arguments", raw_input)?;
        api(py)?.call_method("invoke_function_tool", (), Some(&opts))
    }
    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self.tool)?;
        visit.call(&self.inner)
    }
}

fn callback(py: Python<'_>, value: Callback) -> PyResult<Obj<'_>> {
    let cb = Bound::new(py, value)?;
    cb.setattr("__name__", "invoke")?;
    py.import("inspect")?
        .call_method1("markcoroutinefunction", (cb,))
}

#[pyfunction]
fn guard_function_tool<'p>(tool: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = tool.py();
    let inner = api(py)?.call_method1("separate_tool_timeout", (tool,))?;
    let wrapper = callback(
        py,
        Callback {
            tool: tool.clone().unbind(),
            inner: Some(inner.unbind()),
        },
    )?;
    tool.setattr("on_invoke_tool", wrapper)?;
    Ok(tool.clone())
}

/// Forward the caller's await protocol directly. A child task would change
/// task-local tracing, timeouts and cancellation while a decision is pending.
#[pyclass]
struct ReviewWait {
    tool: Option<Object>,
    inner: Option<Object>,
    ctx: Object,
    raw_input: Object,
    delegate: Option<Object>,
    done: bool,
}
impl ReviewWait {
    fn begin(&mut self, py: Python<'_>) -> PyResult<()> {
        if let Some(tool) = self.tool.take() {
            let m = api(py)?;
            let name = tool.getattr(py, "name")?;
            let args = m
                .getattr("storage")?
                .call_method1("review_arguments", (&name, &self.raw_input))?;
            if !args.is_none() {
                let check = m.call_method1("check_action", (&self.ctx, name, args))?;
                self.delegate = Some(check.call_method0("__await__")?.unbind());
                return Ok(());
            }
        }
        let inner = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("approval already consumed"))?;
        let operation = inner.call1(py, (&self.ctx, &self.raw_input))?;
        self.delegate = Some(operation.call_method0(py, "__await__")?);
        Ok(())
    }
    fn step(
        &mut self,
        py: Python<'_>,
        value: &Obj<'_>,
        error: Option<&Bound<'_, PyTuple>>,
    ) -> PyResult<Object> {
        if self.done {
            return Err(PyRuntimeError::new_err(
                "cannot reuse already awaited coroutine",
            ));
        }
        // Any failure, including cancellation, is terminal. Only a yielded
        // value may suspend this object for another poll.
        self.done = true;
        if self.delegate.is_none() {
            if let Some(args) = error {
                return Err(PyErr::from_value(args.get_item(0)?));
            }
            self.begin(py)?;
        }
        let op = self.delegate.as_ref().unwrap().bind(py);
        let result = if let Some(args) = error {
            op.call_method1("throw", args)
        } else {
            op.call_method1("send", (value,))
        };
        let result = match result {
            Err(e)
                if self.inner.is_some()
                    && error.is_none()
                    && e.is_instance_of::<PyStopIteration>(py)
                    && e.value(py).getattr("value")?.is_none() =>
            {
                // Only a completed review returning None permits continuation.
                self.begin(py)?;
                self.delegate
                    .as_ref()
                    .unwrap()
                    .bind(py)
                    .call_method1("send", (py.None(),))
            }
            other => other,
        };
        self.done = result.is_err();
        result.map(Bound::unbind)
    }
}

#[pymethods]
impl ReviewWait {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Option<Object>> {
        self.step(py, py.None().bind(py), None).map(Some)
    }
    fn send(&mut self, value: &Obj<'_>) -> PyResult<Object> {
        self.step(value.py(), value, None)
    }
    #[pyo3(signature=(*args))]
    fn throw(&mut self, args: &Bound<'_, PyTuple>) -> PyResult<Object> {
        self.step(args.py(), args.py().None().bind(args.py()), Some(args))
    }
    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        self.done = true;
        if let Some(op) = self.delegate.take() {
            op.call_method0(py, "close")?;
        }
        Ok(())
    }
    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self.tool)?;
        visit.call(&self.inner)?;
        visit.call(&self.ctx)?;
        visit.call(&self.raw_input)?;
        visit.call(&self.delegate)
    }
}

#[pymodule(gil_used = true)]
fn action_approvals(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let store = py.import("strix.storage")?;
    m.add("storage", &store)?;
    m.add("asyncio", py.import("asyncio")?)?;
    m.add("logging", py.import("logging")?)?;
    m.add(
        "logger",
        m.getattr("logging")?
            .call_method1("getLogger", (m.name()?,))?,
    )?;
    for (source, names) in [
        ("agents.retry", &["ModelRetryAdviceRequest"][..]),
        ("agents.run_internal.model_retry", &["_evaluate_retry"]),
        ("agents.tool", &["FunctionTool", "invoke_function_tool"]),
        ("litellm.exceptions", &["BadRequestError"]),
        ("strix.config", &["load_settings"]),
        (
            "strix.config.models",
            &[
                "DEFAULT_MODEL_RETRY",
                "StrixProvider",
                "configure_sdk_model_defaults",
            ],
        ),
        ("strix.core.action_approval_files", &["command_files"]),
        ("strix.core.inputs", &["make_model_settings"]),
        ("strix.tools.test_objects.tools", &["matching_test_objects"]),
    ] {
        let module = py.import(source)?;
        for &name in names {
            m.add(name, module.getattr(name)?)?;
        }
    }
    for name in [
        "ACTION_APPROVAL_TOOLS",
        "CATEGORIES",
        "LLM_SYSTEM_PROMPT",
        "PREFILTER_INSTRUCTIONS",
        "build_execution_facts",
        "_JudgeModelError",
        "ActionApprovalGuard",
        "check_action",
    ] {
        m.add(name, store.getattr(name)?)?;
    }
    m.add("_summary", store.getattr("approval_summary")?)?;
    m.add("_context", store.getattr("review_context")?)?;
    let typing = py.import("typing")?;
    let dict = py.import("builtins")?.getattr("dict")?.get_item((
        py.get_type::<pyo3::types::PyString>(),
        typing.getattr("Any")?,
    ))?;
    let callable = py.import("collections.abc")?.getattr("Callable")?;
    m.add(
        "ApprovalEventSink",
        callable.get_item((PyList::new(py, [dict])?, py.None()))?,
    )?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", m.name()?)?;
    attrs.set_item(
        "evaluate",
        py.import("inspect")?
            .call_method1("markcoroutinefunction", (Bound::new(py, Evaluate)?,))?,
    )?;
    let base = store.getattr("ReviewPolicy")?;
    m.add(
        "LlmJudge",
        base.get_type().call1(("LlmJudge", (&base,), attrs))?,
    )?;
    disclosure::register(m)?;
    m.add_function(wrap_pyfunction!(separate_tool_timeout, m)?)?;
    m.add_function(wrap_pyfunction!(guard_function_tool, m)?)
}

#[test]
fn a_denial_or_review_error_never_reaches_the_callback() -> PyResult<()> {
    Python::attach(|py| {
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        for denied in [true, false] {
            let inner = mock.call0()?;
            let delegate = mock.call0()?;
            let error = if denied {
                PyStopIteration::new_err(("blocked",))
            } else {
                PyRuntimeError::new_err("review unavailable")
            };
            delegate
                .getattr("send")?
                .setattr("side_effect", error.value(py))?;
            let mut state = ReviewWait {
                tool: None,
                inner: Some(inner.clone().unbind()),
                ctx: py.None(),
                raw_input: py.None(),
                delegate: Some(delegate.unbind()),
                done: false,
            };
            let err = state.send(py.None().bind(py)).unwrap_err();
            assert!(err.value(py).is(error.value(py)));
            assert!(state.send(py.None().bind(py)).is_err());
            inner.call_method0("assert_not_called")?;
        }
        Ok(())
    })
}
