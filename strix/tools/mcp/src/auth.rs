//! HTTPX bearer credentials stay in memory. Each request can be replayed
//! once, and only after a different token replaces the one that failed.
use crate::await_sdk::wait;
use pyo3::{exceptions::PyAttributeError, prelude::*};
use pyo3::{
    exceptions::{PyException, PyStopAsyncIteration, PyTypeError},
    types::PyDict,
    PyTraverseError, PyVisit,
};

type Obj<'p> = Bound<'p, PyAny>;

#[pyfunction(signature=(owner,token,refresh_token))]
fn init(owner: &Obj<'_>, token: Option<&str>, refresh_token: &Obj<'_>) -> PyResult<()> {
    owner.setattr("_token", token)?;
    owner.setattr("_refresh_token", refresh_token)?;
    owner.setattr("_refresh_generation", 0_u64)?;
    owner.setattr("_pending_refresh", owner.py().None())
}

#[pyfunction]
fn authorize(request: &Obj<'_>, token: Option<&str>) -> PyResult<()> {
    let headers = request.getattr("headers")?;
    if let Some(value) = token.filter(|s| !s.is_empty()) {
        headers.set_item("Authorization", format!("Bearer {value}"))?;
    } else {
        headers.call_method1("pop", ("Authorization", request.py().None()))?;
    }
    Ok(())
}

// The coroutine can be cancelled at either await. Only the elected caller
// clears the pending event. A cancelled callback leaves its generation
// untouched so another waiter can safely take over.
struct RefreshGuard(Py<PyAny>);
impl Drop for RefreshGuard {
    fn drop(&mut self) {
        Python::attach(|py| {
            let owner = self.0.bind(py);
            if let Ok(event) = owner.getattr("_pending_refresh") {
                let _ = owner.setattr("_pending_refresh", py.None());
                let _ = event.call_method0("set");
            }
        });
    }
}

enum Refresh {
    Wait(Py<PyAny>),
    Run(RefreshGuard),
    Reuse,
}

async fn refreshed(
    owner: &Py<PyAny>,
    sent: Option<&str>,
    generation: u64,
) -> PyResult<Option<String>> {
    loop {
        let step = Python::attach(|py| -> PyResult<_> {
            let auth = owner.bind(py);
            let event = auth.getattr("_pending_refresh")?;
            if !event.is_none() {
                return Ok(Refresh::Wait(event.call_method0("wait")?.unbind()));
            }
            if !auth.getattr("_refresh_generation")?.eq(generation)?
                || !auth.getattr("_token")?.eq(sent)?
            {
                return Ok(Refresh::Reuse);
            }
            auth.setattr(
                "_pending_refresh",
                py.import("asyncio")?.call_method0("Event")?,
            )?;
            Ok(Refresh::Run(RefreshGuard(owner.clone_ref(py))))
        })?;
        let _guard = match step {
            Refresh::Wait(op) => {
                wait(op).await?;
                continue;
            }
            Refresh::Reuse => break,
            Refresh::Run(guard) => guard,
        };
        let result = async {
            let op = Python::attach(|py| owner.call_method0(py, "_refresh_token"))?;
            wait(op).await
        }
        .await;
        Python::attach(|py| -> PyResult<()> {
            let auth = owner.bind(py);
            match result {
                Ok(token) => {
                    let value = token.extract::<Option<String>>(py)?;
                    if value.as_ref().is_some_and(|s| !s.is_empty()) && value.as_deref() != sent {
                        auth.setattr("_token", value)?;
                    }
                }
                Err(err) if err.is_instance_of::<PyException>(py) => {
                    // Exception messages may contain credentials.
                    py.import("logging")?
                        .call_method1("getLogger", ("strix.tools.mcp.auth",))?
                        .call_method1(
                            "warning",
                            ("MCP bearer refresh failed (%s)", err.get_type(py).name()?),
                        )?;
                }
                Err(err) => return Err(err),
            }
            auth.setattr("_refresh_generation", generation.wrapping_add(1))
        })?;
        break;
    }
    Python::attach(|py| owner.bind(py).getattr("_token")?.extract())
}

enum Step {
    First(Py<PyAny>),
    Unauthorized(Request, Option<String>, u64),
}

struct Request {
    auth: Py<PyAny>,
    request: Py<PyAny>,
}

#[pyclass(module = "strix.tools.mcp.auth")]
struct Flow {
    active: Option<Request>,
    sent: Option<(Option<String>, u64)>,
}

#[pyfunction]
fn async_auth_flow(owner: Py<PyAny>, request: Py<PyAny>) -> Flow {
    Flow {
        active: Some(Request {
            auth: owner,
            request,
        }),
        sent: None,
    }
}

fn end() -> PyErr {
    PyStopAsyncIteration::new_err(())
}

#[pymethods]
impl Flow {
    fn __aiter__(slf: Py<Self>) -> Py<Self> {
        slf
    }
    fn __anext__<'p>(slf: &Bound<'p, Self>) -> PyResult<Option<Obj<'p>>> {
        slf.call_method1("asend", (slf.py().None(),)).map(Some)
    }
    async fn asend(slf: Py<Self>, response: Py<PyAny>) -> PyResult<Py<PyAny>> {
        let step = Python::attach(|py| -> PyResult<_> {
            let mut flow = slf.borrow_mut(py);
            let Some((token, generation)) = flow.sent.take() else {
                let current = flow.active.as_ref().ok_or_else(end)?;
                if !response.is_none(py) {
                    return Err(PyTypeError::new_err(
                        "cannot send a non-None value to a just-started async generator",
                    ));
                }
                let auth = current.auth.bind(py);
                let token = auth.getattr("_token")?.extract::<Option<String>>()?;
                let generation = auth.getattr("_refresh_generation")?.extract()?;
                authorize(current.request.bind(py), token.as_deref())?;
                let request = current.request.clone_ref(py);
                flow.sent = Some((token, generation));
                return Ok(Step::First(request));
            };
            let current = flow.active.take().ok_or_else(end)?;
            if !response.bind(py).getattr("status_code")?.eq(401)? {
                return Err(end());
            }
            Ok(Step::Unauthorized(current, token, generation))
        })?;
        let (current, sent, generation) = match step {
            Step::First(request) => return Ok(request),
            Step::Unauthorized(current, token, generation) => (current, token, generation),
        };
        let token = refreshed(&current.auth, sent.as_deref(), generation).await?;
        if token == sent || token.as_ref().is_none_or(String::is_empty) {
            return Err(end());
        }
        Python::attach(|py| authorize(current.request.bind(py), token.as_deref()))?;
        Ok(current.request)
    }
    async fn aclose(slf: Py<Self>) {
        Python::attach(|py| slf.borrow_mut(py).__clear__())
    }
    async fn athrow(slf: Py<Self>, exc: Py<PyAny>) -> PyResult<()> {
        Self::aclose(slf).await;
        Err(Python::attach(|py| PyErr::from_value(exc.into_bound(py))))
    }
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        if let Some(req) = &self.active {
            visit.call(&req.auth)?;
            visit.call(&req.request)?;
        }
        Ok(())
    }
    fn __clear__(&mut self) {
        self.active = None;
        self.sent = None;
    }
}

// Delay importing HTTPX until a consumer asks for bearer authentication.
#[pyfunction(pass_module)]
fn __getattr__<'p>(m: &Bound<'p, PyModule>, name: &str) -> PyResult<Obj<'p>> {
    if name != "RefreshingBearerAuth" {
        return Err(PyAttributeError::new_err(name.to_owned()));
    }
    let py = m.py();
    let base = py.import("httpx")?.getattr("Auth")?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", "strix.tools.mcp.auth")?;
    let method = py.import("functools")?.getattr("partialmethod")?;
    attrs.set_item("__init__", method.call1((wrap_pyfunction!(init, m)?,))?)?;
    attrs.set_item(
        "async_auth_flow",
        method.call1((wrap_pyfunction!(async_auth_flow, m)?,))?,
    )?;
    attrs.set_item(
        "_authorize",
        py.import("builtins")?
            .call_method1("staticmethod", (wrap_pyfunction!(authorize, m)?,))?,
    )?;
    let class = base.get_type().call1((name, (&base,), attrs))?;
    m.add(name, &class)?;
    Ok(class)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__all__", vec!["RefreshingBearerAuth"])?;
    m.add_function(wrap_pyfunction!(__getattr__, m)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_token_clears_only_authorization() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            let request = py.import("types")?.call_method0("SimpleNamespace")?;
            let headers = PyDict::new(py);
            headers.set_item("Accept", "application/json")?;
            request.setattr("headers", &headers)?;
            for empty in [None, Some("")] {
                authorize(&request, Some("sample"))?;
                assert!(headers
                    .get_item("Authorization")?
                    .unwrap()
                    .eq("Bearer sample")?);
                authorize(&request, empty)?;
                assert!(!headers.contains("Authorization")?);
                assert!(headers.contains("Accept")?);
            }
            Ok(())
        })
    }
}
