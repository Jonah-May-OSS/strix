//! Command-line namespace validation. The application supplies target resolution
//! and workspace callbacks. No SDK initialization is needed to render help.
#[path = "../../shared/api.rs"]
mod api;
use api::*;

pyo3::create_exception!(
    strix.interface.cli_args,
    ResumeError,
    PyValueError,
    "A prior run cannot be resumed as recorded."
);

#[pymodule(gil_used = true)]
fn cli_args(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    for (module, names) in [
        ("pathlib", &["Path"][..]),
        ("strix.config", &["apply_config_override"]),
        ("strix.config.settings", &["DEFAULT_MAX_TURNS"]),
        (
            "strix.core.paths",
            &["RUNS_DIR_NAME", "run_dir_for", "runtime_state_dir"],
        ),
        ("strix.interface", &["display", "environment"]),
        (
            "strix.interface.display",
            &[
                "get_version",
                "resume_run_list_message",
                "_positive_budget",
                "_positive_int",
                "terminal_attached",
                "parse_skill_names",
            ],
        ),
        ("strix.interface.resume_picker", &["list_run_summaries"]),
        (
            "strix.interface.scan_setup",
            &["attach_workspace_mount", "build_targets_info"],
        ),
        ("strix.interface.update_check", &["self_update"]),
        (
            "strix.interface.utils",
            &[
                "collect_local_sources",
                "resolve_workspace_files",
                "validate_config_file",
            ],
        ),
        (
            "strix.skills",
            &[
                "SKILLS_DIR_ENV",
                "env_skill_dirs",
                "validate_requested_skills",
            ],
        ),
    ] {
        let source = py.import(module)?;
        for &key in names {
            m.add(key, source.getattr(key)?)?;
        }
    }
    m.add(
        "FAIL_ON_SEVERITIES",
        ("critical", "high", "medium", "low", "info"),
    )?;
    m.add("ResumeError", py.get_type::<ResumeError>())?;
    m.add_function(wrap_pyfunction!(load_resume_state, m)?)?;
    m.add_function(wrap_pyfunction!(parse_arguments, m)?)
}

fn validate_files(cli: &Module<'_>, parser: &Obj<'_>, args: &Obj<'_>) -> PyResult<()> {
    let py = args.py();
    let file = args.getattr("instruction_file")?;
    if file.is_truthy()? {
        if args.getattr("instruction")?.is_truthy()? {
            parser.call_method1("error",("Cannot specify both --instruction and --instruction-file. Use one or the other.",))?;
        }
        let path = cli.call_method1("Path", (file,))?;
        let opts = PyDict::new(py);
        opts.set_item("encoding", "utf-8")?;
        let value = path
            .call_method("read_text", (), Some(&opts))
            .and_then(|s| s.call_method0("strip"));
        match value {
            Ok(s) if s.is_truthy()? => args.setattr("instruction", s)?,
            Ok(_) => {
                parser.call_method1("error", (format!("Instruction file '{path}' is empty"),))?;
            }
            Err(e) if e.is_instance_of::<PyException>(py) => {
                parser.call_method1(
                    "error",
                    (format!(
                        "Failed to read instruction file '{path}': {}",
                        e.value(py)
                    ),),
                )?;
            }
            Err(e) => return Err(e),
        }
    }
    match cli.call_method1("resolve_workspace_files", (attr(args, "workspace_file")?,)) {
        Ok(files) => args.setattr("workspace_files", files)?,
        Err(e) if e.is_instance_of::<PyValueError>(py) => {
            parser.call_method1("error", (format!("--workspace-file: {}", e.value(py)),))?;
        }
        Err(e) => return Err(e),
    }
    // Keep the transcript text independent of later changes to instruction.
    let instruction = args.getattr("instruction")?;
    args.setattr(
        "user_explicit_instruction",
        (!args.getattr("resume")?.is_none()).then_some(&instruction),
    )?;
    args.setattr(
        "user_instruction",
        instruction.is_truthy()?.then_some(instruction),
    )
}

#[pyfunction(pass_module)]
fn parse_arguments<'p>(cli: &Module<'p>) -> PyResult<Obj<'p>> {
    let display = cli.getattr("display")?;
    let parser = display.call_method0("cli_parser")?;
    let args = display.call_method1("parse_startup", (&parser,))?;
    for check in ["validate_catalog_options", "validate_output_options"] {
        display.call_method1(check, (&parser, &args))?;
    }
    validate_files(cli, &parser, &args)?;
    let resume = !args.getattr("resume")?.is_none();
    let callback = if resume {
        if display
            .call_method1("wants_resume_picker", (&parser, &args))?
            .is_truthy()?
        {
            return Ok(args);
        }
        "load_resume_state"
    } else {
        if !args.getattr("target")?.is_truthy()? && !args.getattr("target_list")?.is_truthy()? {
            if args.getattr("non_interactive")?.is_truthy()? {
                parser.call_method1(
                    "error",
                    (concat!(
                        "the following arguments are required: -t/--target or --target-list ",
                        "(or use --resume <run_name> to continue a prior scan)"
                    ),),
                )?;
            }
            args.setattr("needs_setup", true)?;
            return Ok(args);
        }
        "build_targets_info"
    };
    if let Err(e) = cli.call_method1(callback, (&args,)) {
        let py = cli.py();
        let usage_error = if resume {
            e.is_instance(py, &cli.getattr("ResumeError")?)
        } else {
            e.is_instance_of::<PyValueError>(py)
        };
        if usage_error {
            parser.call_method1("error", (e.value(py).str()?,))?;
        } else {
            return Err(e);
        }
    }
    Ok(args)
}

/// Restore the saved display and workspace options only after reading the
/// record through the report API. Explicit command-line overrides win.
#[pyfunction(pass_module)]
fn load_resume_state(cli: &Module<'_>, args: &Obj<'_>) -> PyResult<()> {
    let py = cli.py();
    let env = cli.getattr("environment")?;
    let name = args.getattr("resume")?;
    let dir = cli.call_method1("run_dir_for", (&name,))?;
    let state = env.call_method1("read_saved_run", (&name, &dir))?;
    let targets = get(&state, "targets_info")?;
    args.setattr(
        "targets_info",
        if targets.is_truthy()? {
            targets
        } else {
            PyList::empty(py).into_any()
        },
    )?;
    let mount = get(&state, "workspace_mount")?;
    if args.getattr("instruction")?.is_none() {
        args.setattr("instruction", get(&state, "instruction")?)?;
    }
    if !args.getattr("skills")?.is_truthy()? {
        let skills = PyList::empty(py);
        let saved = get(&state, "skills")?;
        if saved.is_truthy()? {
            for item in saved.try_iter()? {
                let s = item?.str()?;
                if s.call_method0("strip")?.is_truthy()? {
                    skills.append(s)?;
                }
            }
        }
        args.setattr("skills", skills)?;
    }
    if !attr(args, "user_instruction")?.is_truthy()? {
        let text = get(&state, "user_instruction")?;
        args.setattr("user_instruction", text.is_truthy()?.then_some(text))?;
    }
    args.setattr(
        "local_sources",
        cli.call_method1("collect_local_sources", (args.getattr("targets_info")?,))?,
    )?;
    args.setattr("workspace_mount", mount.is_truthy()?.then_some(&mount))?;
    env.call_method1("validate_saved_workspace", (args, &state))?;
    if mount.is_truthy()? {
        cli.call_method1("attach_workspace_mount", (args,))?;
    }
    let scope = get(&state, "diff_scope")?;
    if scope.is_truthy()? {
        args.setattr("diff_scope", scope)?;
    }
    let mode = get(&state, "scan_mode")?;
    if mode.is_truthy()? && args.getattr("scan_mode")?.eq("deep")? {
        args.setattr("scan_mode", mode)?;
    }
    env.call_method1(
        "require_snapshot",
        (name, cli.call_method1("runtime_state_dir", (dir,))?),
    )?;
    Ok(())
}

#[test]
fn file_input_preserves_user_text_and_forbids_conflicting_sources() -> PyResult<()> {
    Python::attach(|py| {
        let cli = PyModule::new(py, "cli_args")?;
        let mock = py.import("unittest.mock")?;
        let path = mock.call_method0("Mock")?;
        path.getattr("return_value")?
            .getattr("read_text")?
            .setattr("return_value", "  sample ✓\n")?;
        cli.add("Path", path)?;
        cli.add("resolve_workspace_files", mock.call_method0("Mock")?)?;
        let parser = mock.call_method0("Mock")?;
        let args = py.import("argparse")?.call_method0("Namespace")?;
        args.setattr("instruction_file", "input.txt")?;
        args.setattr("instruction", py.None())?;
        args.setattr("resume", py.None())?;
        validate_files(&cli, &parser, &args)?;
        assert!(args.getattr("user_instruction")?.eq("sample ✓")?);
        assert!(args.getattr("user_explicit_instruction")?.is_none());
        parser.getattr("error")?.call_method0("assert_not_called")?;
        args.setattr("resume", "old")?;
        args.setattr("instruction_file", py.None())?;
        validate_files(&cli, &parser, &args)?;
        assert!(args.getattr("user_explicit_instruction")?.eq("sample ✓")?);
        args.setattr("instruction_file", "input.txt")?;
        parser
            .getattr("error")?
            .setattr("side_effect", py.get_type::<PySystemExit>())?;
        assert!(validate_files(&cli, &parser, &args)
            .unwrap_err()
            .is_instance_of::<PySystemExit>(py));
        Ok(())
    })
}
