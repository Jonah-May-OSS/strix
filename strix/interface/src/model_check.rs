//! Provider health checks. Each model has its own request, timeout and
//! error context. Do not propagate primary-model headers to deduplication.
use crate::{api::*, await_sdk::wait};
use pyo3::{exceptions::PyTimeoutError, types::PyTuple};

fn setup(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.scan_setup")
}

fn connection_error(py: Python<'_>, name: &str, cause: PyErr) -> PyResult<PyErr> {
    if !cause.is_instance_of::<PyException>(py) {
        return Ok(cause);
    }
    let error = PyErr::from_value(
        setup(py)?.call_method1("ModelConnectionError", (name, cause.value(py)))?,
    );
    error.set_cause(py, Some(cause));
    Ok(error)
}

#[pyfunction(signature=(model,*,model_name,extra_headers,extra_body,timeout,api_base_setting))]
async fn preflight_request(
    model: Py<PyAny>,
    model_name: String,
    extra_headers: Py<PyAny>,
    extra_body: Py<PyAny>,
    timeout: i64,
    api_base_setting: String,
) -> PyResult<()> {
    let op = Python::attach(|py| -> PyResult<_> {
        let payload = py.import("strix.config")?.call_method1(
            "preflight_payload",
            (&model_name, extra_headers, extra_body, timeout),
        )?;
        let request =
            model
                .bind(py)
                .call_method("get_response", (), Some(payload.cast::<PyDict>()?))?;
        Ok(py
            .import("asyncio")?
            .call_method1("wait_for", (request, timeout))?
            .unbind())
    })?;
    match wait(op).await {
        Ok(_) => Ok(()),
        Err(e) if Python::attach(|py| e.is_instance_of::<PyTimeoutError>(py)) => {
            Err(PyTimeoutError::new_err(format!(
                "{model_name} did not answer within {timeout}s (LLM_PREFLIGHT_TIMEOUT). \
                 Check {api_base_setting} and that the endpoint is reachable."
            )))
        }
        Err(e) => Err(e),
    }
}

#[pyfunction]
async fn check_route(name: String, provider: Py<PyAny>, settings: Py<PyAny>) -> PyResult<()> {
    let result = async {
        let op = Python::attach(|py| -> PyResult<_> {
            let model = provider.call_method1(py, "get_model", (&name,))?;
            let options = py
                .import("strix.config")?
                .call_method1("preflight_options", (&name, settings))?;
            Ok(setup(py)?
                .call_method(
                    "preflight_request",
                    (model,),
                    Some(options.cast::<PyDict>()?),
                )?
                .unbind())
        })?;
        wait(op).await
    }
    .await;
    match result {
        Ok(_) => Ok(()),
        Err(err) => Err(Python::attach(|py| connection_error(py, &name, err))?),
    }
}

#[pyfunction(signature=(model_name,*,settings=None))]
async fn preflight_model_connection(
    model_name: String,
    settings: Option<Py<PyAny>>,
) -> PyResult<()> {
    let checks = Python::attach(|py| -> PyResult<_> {
        let resolved = match settings {
            Some(value) => value.into_bound(py),
            None => setup(py)?.call_method0("load_settings")?,
        };
        let routes = py
            .import("strix.config")?
            .call_method1("preflight_providers", (model_name, &resolved))?;
        let probe = wrap_pyfunction!(check_route, py)?;
        let mut requests = Vec::new();
        for (name, provider) in routes.cast::<PyDict>()?.iter() {
            requests.push(probe.call1((name, provider, &resolved))?);
        }
        Ok(py
            .import("asyncio")?
            .call_method1("gather", PyTuple::new(py, requests)?)?
            .unbind())
    })?;
    wait(checks).await?;
    Ok(())
}

#[pyfunction]
async fn warm_up_llm(main: Py<PyAny>) -> PyResult<()> {
    let mut name = String::new();
    let result = async {
        let (settings, op) = Python::attach(|py| -> PyResult<_> {
            let cli = main.bind(py);
            let console = cli.call_method0("Console")?;
            cli.getattr("logger")?
                .call_method1("info", ("Warming up LLM connection",))?;
            let settings = cli.call_method0("load_settings")?;
            name = py
                .import("strix.config")?
                .call_method1("preflight_name", (&settings, console))?
                .extract()?;
            let op = cli.call_method(
                "preflight_model_connection",
                (&name,),
                Some(&kw!(py,"settings"=>&settings)),
            )?;
            Ok((settings.unbind(), op.unbind()))
        })?;
        wait(op).await?;
        let second = Python::attach(|py| -> PyResult<_> {
            let cli = main.bind(py);
            cli.getattr("logger")?
                .call_method1("info", ("LLM warm-up succeeded for model %s", &name))?;
            let dedupe = settings.bind(py).getattr("dedupe")?;
            let model = dedupe.getattr("model")?;
            if !model.is_truthy()? {
                return Ok(None);
            }
            name = model.call_method0("strip")?.extract()?;
            let deduper = py
                .import("strix.report.dedupe")?
                .call_method1("resolve_dedupe_model", (dedupe, &name))?;
            let options = py.import("strix.config")?.call_method(
                "preflight_options",
                (&name, settings),
                Some(&kw!(py,"dedupe"=>true)),
            )?;
            Ok(Some(
                cli.call_method(
                    "preflight_request",
                    (deduper,),
                    Some(options.cast::<PyDict>()?),
                )?
                .unbind(),
            ))
        })?;
        if let Some(op) = second {
            wait(op).await?;
            Python::attach(|py| {
                main.bind(py)
                    .getattr("logger")?
                    .call_method1("info", ("LLM warm-up succeeded for dedupe model %s", &name))
                    .map(drop)
            })?;
        }
        Ok::<(), PyErr>(())
    }
    .await;
    if let Err(err) = result {
        return Python::attach(|py| {
            if !err.is_instance_of::<PyException>(py) {
                return Err(err);
            }
            let cli = main.bind(py);
            let routed = err.is_instance(py, &cli.getattr("ModelConnectionError")?);
            let message = if routed {
                "Model route warm-up failed"
            } else {
                "LLM warm-up failed"
            };
            cli.getattr("logger")?.call_method(
                "debug",
                (message,),
                Some(&kw!(py,"exc_info"=>err.value(py))),
            )?;
            if routed {
                Err(err)
            } else {
                Err(connection_error(py, &name, err)?)
            }
        });
    }
    Ok(())
}

#[pyfunction]
fn init_connection_error(owner: &Obj<'_>, model_name: &Obj<'_>, cause: &Obj<'_>) -> PyResult<()> {
    owner
        .py()
        .get_type::<pyo3::exceptions::PyRuntimeError>()
        .call_method1("__init__", (owner, cause.str()?))?;
    owner.setattr("model_name", model_name)
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let base = py.get_type::<pyo3::exceptions::PyRuntimeError>();
    let init = py.import("functools")?.call_method1(
        "partialmethod",
        (wrap_pyfunction!(init_connection_error, m)?,),
    )?;
    let fields = kw!(py,"__module__"=>"strix.interface.scan_setup","__doc__"=>"Model preflight failure annotated with its route.","__init__"=>init);
    m.add(
        "ModelConnectionError",
        base.get_type()
            .call1(("ModelConnectionError", (&base,), fields))?,
    )?;
    export!(
        m,
        preflight_request,
        preflight_model_connection,
        warm_up_llm
    )
}
