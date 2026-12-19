//! Startup diagnostics and progress rendering for the Docker SDK.
use crate::api::*;

#[pyfunction]
fn __getattr__<'p>(py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
    match name {
        "Console" => py.import("rich.console")?.getattr(name),
        "Text" => py.import("rich.text")?.getattr(name),
        "codex" => Ok(py.import("strix.config.codex")?.into_any()),
        "load_settings" => py.import("strix.config")?.getattr(name),
        "report_error" => py.import("strix.telemetry")?.getattr(name),
        "display" => Ok(py.import("strix.interface.display")?.into_any()),
        "logger" => py
            .import("logging")?
            .call_method1("getLogger", ("strix.interface.environment",)),
        _ => Err(pyo3::exceptions::PyAttributeError::new_err(name.to_owned())),
    }
}

#[pyfunction]
fn check_docker_connection(py: Python<'_>) -> PyResult<Obj<'_>> {
    let docker = py.import("strix.runtime.docker_connection")?;
    let error = docker.getattr("DockerConnectionError")?;
    match docker.call_method0("connect_docker") {
        Err(e) if e.is_instance(py, &error) => {
            let exc = e.value(py);
            let utils = py.import("strix.interface.utils")?;
            utils.call_method1(
                "report_error",
                ("docker_unavailable", exc.getattr("cause")?),
            )?;
            let panel = crate::panels::docker_connection_panel(exc)?;
            utils
                .call_method0("Console")?
                .call_method1("print", ("\n", panel, "\n"))?;
            Err(PySystemExit::new_err(1))
        }
        other => other,
    }
}

#[pyfunction]
fn image_exists(client: &Obj<'_>, image_name: &str) -> PyResult<bool> {
    let py = client.py();
    let missing = py.import("docker.errors")?.getattr("ImageNotFound")?;
    match client.getattr("images")?.call_method1("get", (image_name,)) {
        Ok(_) => Ok(true),
        Err(e) if e.is_instance(py, &missing) => Ok(false),
        Err(e) => Err(e),
    }
}

fn progress(m: &Module<'_>, client: &Obj<'_>, image: &Obj<'_>, status: &Obj<'_>) -> PyResult<()> {
    let py = m.py();
    let layers = PyDict::new(py);
    let mut last = PyString::new(py, "").into_any();
    let options = kw!(py, "stream"=>true,"decode"=>true);
    let lines = client
        .getattr("api")?
        .call_method("pull", (image,), Some(&options))?;
    for line in lines.try_iter()? {
        last = m.call_method1("process_pull_line", (line?, &layers, status, last))?;
    }
    Ok(())
}

#[pyfunction(pass_module)]
fn pull_docker_image(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let failure = py.import("docker.errors")?.getattr("DockerException")?;
    let c = m.call_method0("Console")?;
    let client = m.call_method0("check_docker_connection")?;
    let image = m
        .call_method0("load_settings")?
        .getattr("runtime")?
        .getattr("image")?;
    let logger = m.getattr("logger")?;
    if m.call_method1("image_exists", (&client, &image))?
        .is_truthy()?
    {
        logger.call_method1("debug", ("Docker image already present locally: %s", image))?;
        return Ok(());
    }
    logger.call_method1("info", ("Pulling docker image: %s", &image))?;
    c.call_method0("print")?;
    say(&c, &format!("[dim]Pulling image[/] {image}"))?;
    say(
        &c,
        "[dim yellow]This only happens on first run and may take a few minutes...[/]",
    )?;
    c.call_method0("print")?;
    let context = c.call_method(
        "status",
        ("[bold cyan]Downloading image layers...",),
        Some(&kw!(py,"spinner"=>"dots")),
    )?;
    let status = context.call_method0("__enter__")?;
    let result = progress(m, &client, &image, &status);
    if let Err(err) = &result {
        let suppressed = context.call_method1(
            "__exit__",
            (err.get_type(py), err.value(py), err.traceback(py)),
        )?;
        if suppressed.is_truthy()? {
            return Ok(());
        }
    } else {
        context.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
    }
    if let Err(e) = result {
        if !e.is_instance(py, &failure) {
            return Err(e);
        }
        let exc = e.value(py);
        logger.call_method(
            "debug",
            ("Failed to pull docker image %s", image.clone()),
            Some(&kw!(py,"exc_info"=>exc)),
        )?;
        c.call_method0("print")?;
        let panel = m
            .getattr("display")?
            .call_method1("image_error_panel", (image, exc))?;
        c.call_method1("print", (panel, "\n"))?;
        m.call_method1("report_error", ("image_pull_failed", exc))?;
        return Err(PySystemExit::new_err(1));
    }
    logger.call_method1("info", ("Docker image %s ready", image))?;
    let ready = m.call_method0("Text")?;
    ready.call_method(
        "append",
        ("Docker image ready",),
        Some(&kw!(py,"style"=>"#22c55e")),
    )?;
    c.call_method1("print", (ready,))?;
    c.call_method0("print")?;
    Ok(())
}

pub(super) fn register(parent: &Module<'_>) -> PyResult<()> {
    let py = parent.py();
    let name = "strix.interface.environment";
    let m = PyModule::new(py, name)?;
    crate::workspace::register(&m)?;
    let display = parent.getattr("display")?;
    for key in [
        "_missing_web_search_vars",
        "validate_environment",
        "check_docker_installed",
        "process_pull_line",
    ] {
        m.add(key, display.getattr(key)?)?;
    }
    m.add_function(wrap_pyfunction!(__getattr__, &m)?)?;
    m.add_function(wrap_pyfunction!(check_docker_connection, &m)?)?;
    m.add_function(wrap_pyfunction!(image_exists, &m)?)?;
    m.add_function(wrap_pyfunction!(pull_docker_image, &m)?)?;
    py.import("sys")?.getattr("modules")?.set_item(name, &m)?;
    parent.add("environment", m)
}

#[test]
fn image_status_uses_cached_layers_and_closes_on_error() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "environment")?;
        let mock = py.import("unittest.mock")?.getattr("MagicMock")?;
        for key in [
            "Console",
            "Text",
            "logger",
            "check_docker_connection",
            "load_settings",
            "image_exists",
            "process_pull_line",
            "display",
            "report_error",
        ] {
            m.add(key, mock.call0()?)?;
        }
        let image = m
            .getattr("load_settings")?
            .getattr("return_value")?
            .getattr("runtime")?;
        image.setattr("image", "fixture")?;
        let pull = m
            .getattr("check_docker_connection")?
            .getattr("return_value")?
            .getattr("api")?
            .getattr("pull")?;
        let cached = m.getattr("image_exists")?;
        cached.setattr("return_value", true)?;
        pull_docker_image(&m)?;
        pull.call_method0("assert_not_called")?;
        cached.setattr("return_value", false)?;
        pull.setattr("return_value", PyList::new(py, [1, 2])?)?;
        pull_docker_image(&m)?;
        assert_eq!(
            m.getattr("process_pull_line")?
                .getattr("call_count")?
                .extract::<usize>()?,
            2
        );
        let failure = py
            .import("docker.errors")?
            .getattr("DockerException")?
            .call1(("offline",))?;
        pull.setattr("side_effect", &failure)?;
        let err = pull_docker_image(&m).unwrap_err();
        assert!(err.is_instance_of::<PySystemExit>(py));
        m.getattr("report_error")?
            .call_method1("assert_called_once_with", ("image_pull_failed", failure))?;
        let exit = m
            .getattr("Console")?
            .getattr("return_value")?
            .getattr("status")?
            .getattr("return_value")?
            .getattr("__exit__")?;
        assert_eq!(exit.getattr("call_count")?.extract::<usize>()?, 2);
        Ok(())
    })
}
