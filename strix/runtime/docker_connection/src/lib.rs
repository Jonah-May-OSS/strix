//! Resolve the configured Docker endpoint without opening a connection.
//! Client construction stays in docker-py to preserve its environment TLS defaults.
use pyo3::{
    prelude::*,
    types::{PyDict, PyString},
};

mod limits;

type Obj<'p> = Bound<'p, PyAny>;
type Module<'p> = Bound<'p, PyModule>;

#[pyfunction]
fn label<'p>(endpoint: &Obj<'p>) -> PyResult<Obj<'p>> {
    let host = endpoint.getattr("host")?;
    let source = endpoint.getattr("source")?;
    if host.is_truthy()? {
        PyString::new(endpoint.py(), "{} ({})").call_method1("format", (host, source))
    } else {
        Ok(source)
    }
}

#[pyfunction(pass_module)]
fn detail<'p>(m: &Module<'p>, error: &Obj<'p>) -> PyResult<Obj<'p>> {
    m.call_method1("error_detail", (error.getattr("cause")?,))
}

#[pyfunction(pass_module)]
fn init_error(
    m: &Module<'_>,
    error: &Obj<'_>,
    endpoint: &Obj<'_>,
    cause: &Obj<'_>,
) -> PyResult<()> {
    error.setattr("endpoint", endpoint)?;
    error.setattr("cause", m.call_method1("root_cause", (cause,))?)?;
    let message = PyString::new(m.py(), "Cannot connect to Docker at {}: {}").call_method1(
        "format",
        (endpoint.getattr("label")?, error.getattr("detail")?),
    )?;
    m.py()
        .get_type::<pyo3::exceptions::PyRuntimeError>()
        .call_method1("__init__", (error, message))?;
    Ok(())
}

fn endpoint_error<T>(m: &Module<'_>, endpoint: &Obj<'_>, err: PyErr) -> PyResult<T> {
    let py = m.py();
    if !err.value(py).is_instance(&m.getattr("DockerException")?)? {
        return Err(err);
    }
    let wrapped =
        PyErr::from_value(m.call_method1("DockerConnectionError", (endpoint, err.value(py)))?);
    wrapped.set_cause(py, Some(err));
    Err(wrapped)
}

#[pyfunction(pass_module,signature=(environ=None))]
fn resolve_docker_endpoint<'p>(m: &Module<'p>, environ: Option<&Obj<'p>>) -> PyResult<Obj<'p>> {
    let py = m.py();
    let env = match environ {
        Some(obj) => obj.clone(),
        None => py.import("os")?.getattr("environ")?,
    };
    let host = env
        .call_method1("get", ("DOCKER_HOST", ""))?
        .call_method0("strip")?;
    let endpoint = m.getattr("DockerEndpoint")?;
    if host.is_truthy()? {
        return endpoint.call1((host, "DOCKER_HOST"));
    }
    let name = m.call_method0("get_current_context_name")?;
    if name.eq(m.getattr("DEFAULT_CONTEXT")?)? {
        return endpoint.call1((py.None(), "default socket"));
    }
    let source = PyString::new(py, "docker context '{}'").call_method1("format", (&name,))?;
    let context = match m
        .getattr("ContextAPI")?
        .call_method1("get_context", (name,))
    {
        Ok(ctx) => ctx,
        Err(err) => return endpoint_error(m, &endpoint.call1((py.None(), source))?, err),
    };
    if context.is_none() {
        let missing = m.call_method1(
            "DockerException",
            (format!("{source} is selected but does not exist"),),
        )?;
        let failed = endpoint.call1((py.None(), source))?;
        return Err(PyErr::from_value(
            m.call_method1("DockerConnectionError", (failed, missing))?,
        ));
    }
    endpoint.call1((
        context.getattr("Host")?,
        source,
        context.getattr("TLSConfig")?,
    ))
}

#[pyfunction(pass_module)]
fn connect_docker<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let endpoint = m.call_method0("resolve_docker_endpoint")?;
    let docker = m.getattr("docker")?;
    let host = endpoint.getattr("host")?;
    let result = if endpoint.getattr("source")?.eq("DOCKER_HOST")? || host.is_none() {
        docker.call_method0("from_env")
    } else {
        let opts = PyDict::new(m.py());
        opts.set_item("base_url", host)?;
        let tls = endpoint.getattr("tls")?;
        if tls.is_truthy()? {
            opts.set_item("tls", tls)?;
        } else {
            opts.set_item("tls", false)?;
        }
        docker.call_method("DockerClient", (), Some(&opts))
    };
    result.or_else(|e| endpoint_error(m, &endpoint, e))
}

fn install_types(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let builtins = py.import("builtins")?;
    let typing = py.import("typing")?;
    let text = py.get_type::<PyString>();
    let fields = pyo3::types::PyList::empty(py);
    fields.append(("host", typing.getattr("Optional")?.get_item(&text)?))?;
    fields.append(("source", text))?;
    fields.append(("tls", typing.getattr("Any")?, py.None()))?;
    let namespace = PyDict::new(py);
    namespace.set_item(
        "label",
        builtins.call_method1("property", (wrap_pyfunction!(label, m)?,))?,
    )?;
    let opts = PyDict::new(py);
    opts.set_item("namespace", namespace)?;
    opts.set_item("module", m.name()?)?;
    opts.set_item("frozen", true)?;
    m.add(
        "DockerEndpoint",
        py.import("dataclasses")?.call_method(
            "make_dataclass",
            ("DockerEndpoint", fields),
            Some(&opts),
        )?,
    )?;

    // Bind a native initializer to a real RuntimeError subclass so Python
    // consumers can catch it and inspect both the endpoint and original error.
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", m.name()?)?;
    attrs.set_item(
        "__init__",
        py.import("functools")?
            .call_method1("partialmethod", (wrap_pyfunction!(init_error, m)?,))?,
    )?;
    attrs.set_item(
        "detail",
        builtins.call_method1("property", (wrap_pyfunction!(detail, m)?,))?,
    )?;
    let base = py.get_type::<pyo3::exceptions::PyRuntimeError>();
    m.add(
        "DockerConnectionError",
        builtins.call_method1("type", ("DockerConnectionError", (base,), attrs))?,
    )
}

#[pymodule(gil_used = true)]
fn docker_connection(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("DEFAULT_CONTEXT", "default")?;
    m.add("docker", py.import("docker")?)?;
    for (module, name) in [
        ("docker.context", "ContextAPI"),
        ("docker.context.config", "get_current_context_name"),
        ("docker.errors", "DockerException"),
        ("strix.runtime.status", "root_cause"),
        ("strix.runtime.status", "error_detail"),
    ] {
        m.add(name, py.import(module)?.getattr(name)?)?;
    }
    limits::register(m)?;
    install_types(m)?;
    m.add_function(wrap_pyfunction!(resolve_docker_endpoint, m)?)?;
    m.add_function(wrap_pyfunction!(connect_docker, m)?)
}

#[test]
fn local_endpoint_has_frozen_value_semantics() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "test_endpoint")?;
        install_types(&m)?;
        let cls = m.getattr("DockerEndpoint")?;
        let local = cls.call1((py.None(), "default socket"))?;
        assert!(local.getattr("label")?.eq("default socket")?);
        assert!(local.setattr("host", "changed").is_err());
        assert!(local.eq(cls.call1((py.None(), "default socket"))?)?);
        let env = PyDict::new(py);
        env.set_item("DOCKER_HOST", "  unix:///test.sock  ")?;
        let explicit = resolve_docker_endpoint(&m, Some(&env))?;
        assert!(explicit
            .getattr("label")?
            .eq("unix:///test.sock (DOCKER_HOST)")?);
        Ok(())
    })
}
