//! Terminal output ownership and selection of the packaged or development UI.
use super::api::*;
use pyo3::exceptions::PyRuntimeError;

fn runtime(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.tui.runtime")
}

#[pyfunction]
fn binary_command(py: Python<'_>) -> PyResult<Vec<String>> {
    let module = runtime(py)?;
    let source = module.call_method0("tui_source_dir")?;
    // Only run Go when source is present. Never search PATH for a sidecar.
    if source
        .call_method1("joinpath", ("go.mod",))?
        .call_method0("is_file")?
        .is_truthy()?
        && py
            .import("shutil")?
            .call_method1("which", ("go",))?
            .is_truthy()?
    {
        return Ok(vec!["go".into(), "run".into(), "./cmd/strix-tui".into()]);
    }
    let file = module.call_method1(
        "get_strix_resource_path",
        ("bin", module.call_method0("tui_executable")?),
    )?;
    if file.call_method0("is_file")?.is_truthy()? {
        return Ok(vec![text(&file)?]);
    }
    Err(PyRuntimeError::new_err(
        "Bubble Tea TUI binary not found. Reinstall Strix from an official platform wheel.",
    ))
}

// Redirect only Python bindings. The subprocess keeps the real terminal file
// descriptors. ExitStack restores both streams before closing the sink.
#[pyfunction]
fn terminal_output(py: Python<'_>) -> PyResult<Obj<'_>> {
    let context = py.import("contextlib")?;
    let stack = context.call_method0("ExitStack")?;
    let sink = runtime(py)?.call_method0("_open_output_sink")?;
    stack.call_method1("callback", (sink.getattr("close")?,))?;
    for method in ["redirect_stdout", "redirect_stderr"] {
        if let Err(e) = context
            .call_method1(method, (&sink,))
            .and_then(|cm| stack.call_method1("enter_context", (cm,)))
        {
            stack.call_method0("close")?;
            return Err(e);
        }
    }
    Ok(stack)
}

#[pyfunction]
fn launch_options<'p>(owner: &Obj<'p>, stdout: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = owner.py();
    let module = runtime(py)?;
    let env = module.call_method0("child_environment")?;
    env.set_item("STRIX_VERSION", module.call_method0("package_version")?)?;
    let command = owner.call_method0("binary_command")?;
    let source =
        command.len()? >= 2 && command.get_item(0)?.eq("go")? && command.get_item(1)?.eq("run")?;
    let (cwd, timeout) = if source {
        let cwd = module.call_method0("tui_source_dir")?.str()?;
        let opts = kw!(py,"file"=>stdout,"flush"=>true);
        py.import("builtins")?.call_method(
            "print",
            ("\x1b[2mCompiling the TUI from source (cached after the first run)...\x1b[0m",),
            Some(&opts),
        )?;
        (
            Some(cwd),
            Some(module.getattr("_GO_RUN_HANDSHAKE_TIMEOUT")?),
        )
    } else {
        (None, None)
    };
    Ok((command, env, cwd, timeout).into_pyobject(py)?.into_any())
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(m, binary_command, terminal_output, launch_options)
}
