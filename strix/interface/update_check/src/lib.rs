//! CLI update host. The report worker owns release selection, verification and cache format.
use pyo3::{
    exceptions::{
        PyException, PyFileNotFoundError, PyOSError, PyRuntimeError, PyTypeError, PyValueError,
    },
    prelude::*,
    types::{PyBool, PyDict, PyString},
};
type Module<'p> = Bound<'p, PyModule>;
type Obj<'p> = Bound<'p, PyAny>;
macro_rules! fields {
    ($py:expr, $($key:literal => $value:expr),* $(,)?) => {{
        let fields=PyDict::new($py);
        $(fields.set_item($key,$value)?;)*
        fields
    }}
}

fn debug(m: &Module<'_>, msg: &str, error: &PyErr) -> PyResult<()> {
    let py = m.py();
    m.getattr("logger")?.call_method(
        "debug",
        (msg,),
        Some(&fields!(py,"exc_info"=>error.value(py))),
    )?;
    Ok(())
}

fn unavailable(py: Python<'_>, error: &PyErr) -> PyResult<bool> {
    Ok(error.is_instance_of::<PyOSError>(py)
        || error.is_instance_of::<PyValueError>(py)
        || error
            .value(py)
            .is_instance(&py.import("subprocess")?.getattr("SubprocessError")?)?)
}

fn network_mode(py: Python<'_>) -> PyResult<bool> {
    let os = py.import("os")?;
    let mode = os.call_method1("getenv", ("STRIX_REQUIRE_PQC", "0"))?;
    let strict = mode.eq("1")?;
    let unsupported = || PyRuntimeError::new_err("Unsupported update network settings");
    if !strict && !mode.eq("0")? {
        return Err(unsupported());
    }
    for key in [
        "HTTPS_PROXY",
        "ALL_PROXY",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
    ] {
        if os.call_method1("getenv", (key,))?.is_truthy()?
            || os
                .call_method1("getenv", (key.to_lowercase(),))?
                .is_truthy()?
        {
            return Err(unsupported());
        }
    }
    Ok(strict)
}

fn worker<'p>(
    m: &Module<'p>,
    operation: &str,
    fields: Option<&Bound<'p, PyDict>>,
    download: bool,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let request = fields!(py,"operation"=>operation);
    let (command, timeout) = if download {
        request.set_item("strict", network_mode(py)?)?;
        (
            "update-download",
            if operation == "latest" { 10 } else { 120 },
        )
    } else {
        ("update-metadata", 5)
    };
    let binary = m.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        return Err(PyFileNotFoundError::new_err(
            "Install the matching strix-report binary",
        ));
    }
    if let Some(extra) = fields {
        request.call_method1("update", (extra,))?;
    }
    let json = py.import("json")?;
    let body = json
        .call_method1("dumps", (request,))?
        .call_method0("encode")?;
    let output = m.call_method(
        "run_native",
        (vec![binary.str()?, PyString::new(py, command)], body),
        Some(&fields!(py,"timeout"=>timeout)),
    )?;
    let response = json.call_method1("loads", (output,))?;
    if response.is_instance_of::<PyDict>() {
        Ok(response)
    } else if download {
        Err(PyTypeError::new_err("Invalid update response"))
    } else {
        Ok(PyDict::new(py).into_any())
    }
}

#[pyfunction(pass_module,signature=(operation,**fields))]
fn _metadata<'p>(
    m: &Module<'p>,
    operation: &str,
    fields: Option<&Bound<'p, PyDict>>,
) -> PyResult<Obj<'p>> {
    match worker(m, operation, fields, false) {
        Err(e) if unavailable(m.py(), &e)? => {
            debug(m, "update metadata unavailable", &e)?;
            Ok(PyDict::new(m.py()).into_any())
        }
        other => other,
    }
}

#[pyfunction(pass_module,signature=(operation,**fields))]
fn _download<'p>(
    m: &Module<'p>,
    operation: &str,
    fields: Option<&Bound<'p, PyDict>>,
) -> PyResult<Obj<'p>> {
    worker(m, operation, fields, true)
}

#[pyfunction(pass_module)]
fn _installation<'p>(m: &Module<'p>, binary: bool, prefix: &str) -> PyResult<(Obj<'p>, Obj<'p>)> {
    let data = m.call_method(
        "_metadata",
        ("installation",),
        Some(&fields!(m.py(),"binary"=>binary,"prefix"=>prefix)),
    )?;
    if !data.is_truthy()? {
        return Err(PyRuntimeError::new_err(
            "Install the matching strix-report to check the upgrade method",
        ));
    }
    Ok((data.get_item("method")?, data.get_item("commands")?))
}

// The worker can release the GIL. Hold a Python lock over each read-modify-write.
#[pyfunction(pass_module,signature=(operation,**fields))]
fn _cache<'p>(
    m: &Module<'p>,
    operation: &str,
    fields: Option<&Bound<'p, PyDict>>,
) -> PyResult<Obj<'p>> {
    let args = fields!(m.py(),"cache"=>m.getattr("_CACHE_PATH")?.str()?);
    if let Some(extra) = fields {
        if extra.contains("cache")? {
            return Err(PyTypeError::new_err("multiple values for cache"));
        }
        args.call_method1("update", (extra,))?;
    }
    let lock = m.getattr("_cache_lock")?;
    lock.call_method0("acquire")?;
    let result = m.call_method("_metadata", (operation,), Some(&args));
    lock.call_method0("release")?;
    result
}

#[pyfunction(pass_module)]
fn _fetch_latest_version(m: &Module<'_>) -> PyResult<Option<String>> {
    let fetch = || -> PyResult<Option<String>> {
        let args = fields!(m.py(),"binary"=>m.call_method0("is_binary_install")?);
        let version = m
            .call_method("_download", ("latest",), Some(&args))?
            .call_method1("get", ("version",))?;
        if version.is_instance_of::<PyString>() {
            version.extract()
        } else {
            Ok(None)
        }
    };
    match fetch() {
        Err(e)
            if e.is_instance_of::<PyRuntimeError>(m.py())
                || e.is_instance_of::<PyTypeError>(m.py())
                || unavailable(m.py(), &e)? =>
        {
            debug(m, "update check failed", &e)?;
            Ok(None)
        }
        result => result,
    }
}

fn cache_version(m: &Module<'_>, operation: &str, version: &str) -> PyResult<()> {
    m.call_method(
        "_cache",
        (operation,),
        Some(&fields!(m.py(),"version"=>version)),
    )?;
    Ok(())
}

#[pyfunction(pass_module)]
fn skip_version(m: &Module<'_>, version: &str) -> PyResult<()> {
    cache_version(m, "skip", version)
}

#[pyfunction(pass_module)]
fn _refresh_cache(m: &Module<'_>) -> PyResult<()> {
    let version = m.call_method0("_fetch_latest_version")?;
    if version.is_truthy()? {
        cache_version(m, "record", &version.extract::<String>()?)?;
    }
    Ok(())
}

#[pyfunction(pass_module)]
fn start_background_check(m: &Module<'_>) -> PyResult<()> {
    if m.call_method0("_is_disabled")?.is_truthy()? {
        return Ok(());
    }
    let thread = m.getattr("_background_thread")?;
    if !thread.is_none() && thread.call_method0("is_alive")?.is_truthy()? {
        return Ok(());
    }
    let py = m.py();
    let opts = fields!(py,"current"=>m.call_method0("get_version")?,"respect_skip"=>true);
    let fresh = m
        .call_method("_cache", ("status",), Some(&opts))?
        .call_method1("get", ("fresh",))?;
    if fresh.is(PyBool::new(py, false)) {
        let opts = fields!(py,"target"=>m.getattr("_refresh_cache")?,"daemon"=>true);
        let thread = py
            .import("threading")?
            .call_method("Thread", (), Some(&opts))?;
        m.setattr("_background_thread", &thread)?;
        thread.call_method0("start")?;
    }
    Ok(())
}

fn print(console: &Obj<'_>, line: &str) -> PyResult<()> {
    console.call_method1("print", (line,))?;
    Ok(())
}

#[pyfunction(pass_module)]
fn run_package_upgrade(m: &Module<'_>, console: &Obj<'_>, method: &str) -> PyResult<bool> {
    let py = m.py();
    let upgrade = m
        .call_method1("get_upgrade_command", (method,))?
        .extract::<String>()?;
    let command = upgrade.split_whitespace().collect::<Vec<_>>();
    print(
        console,
        &format!("[dim]Running[/] [#60a5fa]{}[/]", command.join(" ")),
    )?;
    let result =
        py.import("subprocess")?
            .call_method("run", (command,), Some(&fields!(py,"check"=>false)));
    let code = match result {
        Ok(result) => result.getattr("returncode")?.extract::<i64>()?,
        Err(e) if e.is_instance_of::<PyOSError>(py) => {
            print(
                console,
                &format!("[bold red]Update failed:[/] {}", e.value(py)),
            )?;
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    if code != 0 {
        print(console,&format!("[bold red]Update failed[/] [dim](exit code {code}).[/] Run it manually: [#60a5fa]{upgrade}[/]"))?;
        return Ok(false);
    }
    print(
        console,
        "[#22c55e]✓ strix updated — restart the scan to use the new version[/]",
    )?;
    Ok(true)
}

#[pyfunction(pass_module)]
fn prompt_update_if_available(m: &Module<'_>, console: &Obj<'_>) -> PyResult<bool> {
    let py = m.py();
    let sys = py.import("sys")?;
    for stream in ["stdin", "stdout"] {
        if !sys.getattr(stream)?.call_method0("isatty")?.is_truthy()? {
            return Ok(false);
        }
    }
    let plan = m.call_method(
        "_show_notice",
        (console,),
        Some(&fields!(py,"interactive"=>true)),
    )?;
    if !plan.is_truthy()? {
        return Ok(false);
    }
    let opts = fields!(py,"choices"=>plan.get_item("choices")?,"default"=>plan.get_item("default")?,"console"=>console);
    let choice =
        m.getattr("Prompt")?
            .call_method("ask", (plan.get_item("prompt")?,), Some(&opts))?;
    console.call_method0("print")?;
    if choice.eq("s")? {
        m.call_method1("skip_version", (plan.get_item("version")?,))?;
    }
    if !choice.eq("y")? {
        return Ok(false);
    }
    let method = plan.get_item("method")?;
    if method.eq("binary")? {
        m.call_method(
            "self_update",
            (console,),
            Some(&fields!(py,"version"=>plan.get_item("version")?)),
        )?
        .extract()
    } else {
        m.call_method1("run_package_upgrade", (console, method))?
            .extract()
    }
}

#[pyfunction(pass_module)]
fn restart_env<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    m.call_method1("process_environment", ("restart",))
}

#[pyfunction(pass_module)]
fn restart_after_update(m: &Module<'_>) -> PyResult<()> {
    let sys = m.py().import("sys")?;
    m.py().import("os")?.call_method1(
        "execve",
        (
            sys.getattr("executable")?,
            sys.getattr("argv")?,
            m.call_method0("restart_env")?,
        ),
    )?;
    Ok(())
}

fn publish(staged: &Obj<'_>, current: &Obj<'_>, windows: bool) -> PyResult<()> {
    if !windows {
        staged.call_method1("replace", (current,))?;
        return Ok(());
    }
    // A running Windows executable must be renamed before publication.
    let name = current
        .getattr("name")?
        .call_method1("__add__", (".old",))?;
    let old = current.call_method1("with_name", (name,))?;
    current.call_method1("replace", (&old,))?;
    if let Err(e) = staged.call_method1("replace", (current,)) {
        if e.is_instance_of::<PyOSError>(current.py()) {
            old.call_method1("rename", (current,))?;
        }
        return Err(e);
    }
    Ok(())
}

fn stage(
    m: &Module<'_>,
    version: &str,
    target: &str,
    current: &Obj<'_>,
    tmp: &Obj<'_>,
) -> PyResult<()> {
    let py = m.py();
    let options = fields!(py,"version"=>version,"platform"=>target,"directory"=>tmp);
    let response = match m.call_method("_download", ("stage",), Some(&options)) {
        Err(error)
            if error
                .value(py)
                .is_instance(&py.import("subprocess")?.getattr("CalledProcessError")?)? =>
        {
            let e =
                PyRuntimeError::new_err("Could not download or verify the release and its SHA-256");
            e.set_cause(py, Some(error));
            return Err(e);
        }
        other => other?,
    };
    let staged = py
        .import("pathlib")?
        .call_method1("Path", (tmp, "strix.new"))?;
    if !response
        .call_method1("get", ("staged",))?
        .is(PyBool::new(py, true))
        || staged.call_method0("is_symlink")?.is_truthy()?
        || !staged.call_method0("is_file")?.is_truthy()?
    {
        return Err(PyRuntimeError::new_err("Missing verified release"));
    }
    publish(&staged, current, target.starts_with("windows-"))
}

#[pyfunction(pass_module)]
fn _download_and_replace(
    m: &Module<'_>,
    version: &str,
    target: &str,
    console: &Obj<'_>,
) -> PyResult<()> {
    let py = m.py();
    let exe = py.import("sys")?.getattr("executable")?;
    let current = py
        .import("pathlib")?
        .call_method1("Path", (exe,))?
        .call_method0("resolve")?;
    print(
        console,
        &format!("[dim]Downloading and verifying strix {version} for {target}[/]"),
    )?;
    let opts = fields!(py,"dir"=>current.getattr("parent")?);
    let tmp = py
        .import("tempfile")?
        .call_method("TemporaryDirectory", (), Some(&opts))?;
    let result = stage(m, version, target, &current, &tmp.getattr("name")?);
    tmp.call_method0("cleanup")?;
    result
}

fn package_instructions(m: &Module<'_>, console: &Obj<'_>) -> PyResult<()> {
    match m.call_method0("get_install_method") {
        Err(e) if e.is_instance_of::<PyRuntimeError>(m.py()) => print(
            console,
            &format!("[bold red]Update unavailable[/] {}", e.value(m.py())),
        ),
        Err(e) => Err(e),
        Ok(method) => {
            let upgrade = m.call_method1("get_upgrade_command", (&method,))?;
            print(console,&format!("[#eab308]This strix was installed via {method};[/] upgrade it with: [#60a5fa]{upgrade}[/]"))
        }
    }
}

#[pyfunction(pass_module,signature=(console=None,version=None))]
fn self_update(
    m: &Module<'_>,
    console: Option<Obj<'_>>,
    version: Option<String>,
) -> PyResult<bool> {
    let py = m.py();
    let console = match console {
        Some(c) if c.is_truthy()? => c,
        _ => m.call_method0("Console")?,
    };
    if !m.call_method0("is_binary_install")?.is_truthy()? {
        package_instructions(m, &console)?;
        return Ok(false);
    }
    let latest = match version.filter(|s| !s.is_empty()) {
        Some(v) => Some(v),
        None => m
            .call_method0("_fetch_latest_version")?
            .extract::<Option<String>>()?,
    };
    let current = m.call_method0("get_version")?;
    let platform = py.import("platform")?;
    let release = if let Some(version) = latest.filter(|v| !v.is_empty()) {
        let fields = fields!(py,"current"=>&current,"version"=>version,"system"=>platform.call_method0("system")?,"machine"=>platform.call_method0("machine")?);
        m.call_method("_metadata", ("release",), Some(&fields))?
    } else {
        py.None().into_bound(py)
    };
    if !release.is_truthy()? {
        print(
            &console,
            "[bold red]Could not determine or validate the latest strix version.[/]",
        )?;
        return Ok(false);
    }
    let latest = release.get_item("version")?.extract::<String>()?;
    if !release.get_item("newer")?.is_truthy()? {
        print(
            &console,
            &format!("[#22c55e]strix {current} is already the latest version.[/]"),
        )?;
        return Ok(true);
    }
    let target = release.get_item("target")?;
    if !target.is_truthy()? {
        let (system, machine) = (
            platform.call_method0("system")?,
            platform.call_method0("machine")?,
        );
        print(
            &console,
            &format!("[bold red]No prebuilt binary for this platform ({system}/{machine}).[/]"),
        )?;
        return Ok(false);
    }
    if let Err(e) = m.call_method1("_download_and_replace", (&latest, target, &console)) {
        if !e.is_instance_of::<PyException>(py) {
            return Err(e);
        }
        debug(m, "self-update failed", &e)?;
        print(
            &console,
            &format!("[bold red]Update failed:[/] {}", e.value(py)),
        )?;
        print(&console,"[dim]You can reinstall manually with:[/] [#60a5fa]curl -sSL https://strix.ai/install | bash[/]")?;
        return Ok(false);
    }
    cache_version(m, "record", &latest)?;
    print(
        &console,
        &format!("[#22c55e]✓ Updated strix to {latest}[/]"),
    )?;
    Ok(true)
}

#[pymodule(gil_used = true)]
fn update_check(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let interface = py.import("strix.interface")?;
    let display = interface.getattr("display")?;
    let native = py.import("strix.interface.viewer.native")?;
    let threading = py.import("threading")?;
    let home = py
        .import("pathlib")?
        .getattr("Path")?
        .call_method0("home")?;
    m.add(
        "_CACHE_PATH",
        home.call_method1("joinpath", (".strix", "update-check.json"))?,
    )?;
    m.add("_cache_lock", threading.call_method0("Lock")?)?;
    m.add("_background_thread", py.None())?;
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", (m.name()?,))?,
    )?;
    m.add("_is_disabled", interface.getattr("notifications_disabled")?)?;
    m.add("_show_notice", interface.getattr("show_notice")?)?;
    for name in ["get_available_update", "notify_update"] {
        m.add(name, interface.getattr(name)?)?;
    }
    for name in [
        "get_upgrade_command",
        "get_install_method",
        "is_binary_install",
    ] {
        m.add(name, display.getattr(name)?)?;
    }
    for name in ["executable", "run_native"] {
        m.add(name, native.getattr(name)?)?;
    }
    for (module, name) in [
        ("rich.console", "Console"),
        ("rich.prompt", "Prompt"),
        ("strix.telemetry._common", "get_version"),
        ("strix.utils.local_policy", "process_environment"),
    ] {
        m.add(name, py.import(module)?.getattr(name)?)?;
    }
    let lru = py.import("functools")?.call_method1("lru_cache", (1,))?;
    m.add(
        "_installation",
        lru.call1((wrap_pyfunction!(_installation, m)?,))?,
    )?;
    macro_rules! expose {($($name:ident),+ $(,)?)=>{$(m.add_function(wrap_pyfunction!($name,m)?)?;)+}}
    expose!(
        _metadata,
        _download,
        _cache,
        _fetch_latest_version,
        skip_version,
        _refresh_cache,
        start_background_check,
        run_package_upgrade,
        prompt_update_if_available,
        restart_env,
        restart_after_update,
        _download_and_replace,
        self_update
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_publish_restores_previous_binary_on_failure() -> PyResult<()> {
        Python::attach(|py| {
            let mock = py.import("unittest.mock")?;
            let current = mock.call_method0("Mock")?;
            current.setattr("name", "app.exe")?;
            let old = current.getattr("with_name")?.getattr("return_value")?;
            let staged = mock.call_method0("Mock")?;
            staged
                .getattr("replace")?
                .setattr("side_effect", py.get_type::<PyOSError>())?;
            let err = publish(&staged, &current, true).unwrap_err();
            assert!(err.is_instance_of::<PyOSError>(py));
            current
                .getattr("with_name")?
                .call_method1("assert_called_once_with", ("app.exe.old",))?;
            current
                .getattr("replace")?
                .call_method1("assert_called_once_with", (&old,))?;
            old.getattr("rename")?
                .call_method1("assert_called_once_with", (current,))?;
            Ok(())
        })
    }

    #[test]
    fn metadata_errors_release_the_cache_lock() -> PyResult<()> {
        Python::attach(|py| {
            let m = PyModule::new(py, "cache_test")?;
            let lock = py.import("threading")?.call_method0("Lock")?;
            m.add("_cache_lock", &lock)?;
            m.add("_CACHE_PATH", "test.json")?;
            let worker = py.import("unittest.mock")?.call_method0("Mock")?;
            worker.setattr("side_effect", py.get_type::<PyRuntimeError>())?;
            m.add("_metadata", worker)?;
            let err = _cache(&m, "skip", None).unwrap_err();
            assert!(err.is_instance_of::<PyRuntimeError>(py));
            assert!(!lock.call_method0("locked")?.is_truthy()?);
            Ok(())
        })
    }
}
