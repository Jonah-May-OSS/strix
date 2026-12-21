//! Console initialization, help and local command routing. Keep these paths
//! independent of model initialization and Docker.
use crate::api::*;

const HELP: &str = r#"Additional commands:
  strix cloud ...          Use the managed Strix platform
  strix report ...         Browse and export saved reports with Rust
  strix ticket ...         Preview or submit a local finding to GitHub or Jira
  strix auth ...           Manage model-subscription sign-in
  strix view [RUN]         View a completed or running scan
  strix completions SHELL  Generate zsh, bash, or fish tab completion"#;

// Handle help and offline exits before starting any background imports.
// Interactive choices and update notices must precede environment checks.
#[pyfunction]
fn console_arguments<'p>(main: &Obj<'p>) -> PyResult<Obj<'p>> {
    let display = main.getattr("display")?;
    display.call_method1("initialize_console", (main,))?;
    main.call_method0("start_import_warmup")?;
    let args = main.call_method0("parse_arguments")?;
    main.call_method1("_fall_back_to_headless", (&args,))?;
    display.call_method1("check_updates", (&args,))?;
    if args.getattr("resume_picker")?.is_truthy()? {
        main.call_method1("_pick_run_to_resume", (&args,))?;
    }
    Ok(args)
}

#[pyfunction]
fn initialize_console(main: &Obj<'_>) -> PyResult<()> {
    let py = main.py();
    let sys = py.import("sys")?;
    if sys.getattr("platform")?.eq("win32")? {
        py.import("strix.interface.entrypoint")?
            .call_method0("force_utf8_streams")?;
        let asyncio = py.import("asyncio")?;
        let policy = asyncio.call_method0("WindowsSelectorEventLoopPolicy")?;
        asyncio.call_method1("set_event_loop_policy", (policy,))?;
    }
    main.call_method0("setup_console_logging")?;
    let argv = sys.getattr("argv")?;
    let argv = argv.cast::<PyList>()?;
    if argv.len() < 2 {
        return Ok(());
    }
    let command = text(&argv.get_item(1)?)?;
    if argv.len() == 2 && matches!(command.as_str(), "-h" | "--help") {
        if let Err(e) = main.call_method0("parse_arguments") {
            if !e.is_instance_of::<PySystemExit>(py) {
                return Err(e);
            }
            main.call_method0("Console")?.call_method(
                "print",
                (HELP,),
                Some(&kw!(py,"markup"=>false)),
            )?;
            return Err(e);
        }
    }
    let (module, method, offset) = match command.as_str() {
        "ticket" => ("strix.interface.entrypoint", "run_report", 1),
        "view" => ("strix.interface.entrypoint", "run_view", 2),
        "auth" => ("strix.interface.auth_cli", "run_auth", 2),
        "completion" | "completions" => ("strix.interface.entrypoint", "run_completions", 2),
        "cloud" => ("strix.interface.cloud", "run_cloud", 2),
        _ => return Ok(()),
    };
    let code = py
        .import(module)?
        .call_method1(method, (argv.get_slice(offset, argv.len()),))?;
    Err(PyErr::from_value(
        py.get_type::<PySystemExit>().call1((code,))?,
    ))
}

fn dim(main: &Module<'_>, message: &str) -> PyResult<()> {
    main.call_method0("Console")?.call_method(
        "print",
        (message,),
        Some(&kw!(main.py(),"style"=>"dim")),
    )?;
    Ok(())
}

#[pyfunction]
fn _fall_back_to_headless(args: &Obj<'_>) -> PyResult<()> {
    let main = args.py().import("strix.interface.main")?;
    if args.getattr("non_interactive")?.is_truthy()?
        || args.getattr("resume_picker")?.is_truthy()?
        || main.call_method0("terminal_attached")?.is_truthy()?
    {
        return Ok(());
    }
    if args.getattr("needs_setup")?.is_truthy()? {
        main.call_method1("report_error", ("no_terminal_for_setup",))?;
        main.call_method1(
            "_print_error_panel",
            (
                "NO TERMINAL ATTACHED",
                "The interactive interface needs a terminal and no target was given.\nPass -t \
                <target> -n to run headless.",
            ),
        )?;
        return Err(PySystemExit::new_err(1));
    }
    args.setattr("non_interactive", true)?;
    dim(
        &main,
        "No terminal attached, running headless (same as -n).",
    )
}

#[pyfunction]
fn _pick_run_to_resume(args: &Obj<'_>) -> PyResult<()> {
    let py = args.py();
    let main = py.import("strix.interface.main")?;
    let picker = py.import("strix.interface.resume_picker")?;
    let opts = kw!(py,"runs_dir"=>main.getattr("RUNS_DIR_NAME")?);
    let selection = picker
        .call_method0("list_run_summaries")
        .and_then(|runs| picker.call_method("pick_run", (runs,), Some(&opts)));
    let chosen = match selection {
        Err(e) if e.is_instance(py, &picker.getattr("PickerUnavailableError")?) => {
            let msg =
                main.call_method1("resume_run_list_message", (format!("{}.", e.value(py)),))?;
            main.call_method1("_print_cli_error", (msg,))?;
            return Err(PySystemExit::new_err(2));
        }
        result => result?,
    };
    if chosen.is_none() {
        dim(&main, "No run selected.")?;
        return Err(PySystemExit::new_err(0));
    }
    args.setattr("resume", chosen.getattr("run_name")?)?;
    match main.call_method1("load_resume_state", (args,)) {
        Err(e) if e.is_instance(py, &main.getattr("ResumeError")?) => {
            main.call_method1("_print_cli_error", (e.value(py).str()?,))?;
            Err(PySystemExit::new_err(2))
        }
        other => other.map(drop),
    }
}

#[pyfunction]
fn check_updates(args: &Obj<'_>) -> PyResult<()> {
    let py = args.py();
    let main = py.import("strix.interface.main")?;
    main.call_method0("start_background_check")?;
    if !args.getattr("non_interactive")?.is_truthy()?
        && main
            .call_method1(
                "prompt_update_if_available",
                (main.call_method0("Console")?,),
            )?
            .is_truthy()?
    {
        if main.call_method0("is_binary_install")?.is_truthy()?
            && !py.import("sys")?.getattr("platform")?.eq("win32")?
        {
            main.call_method0("restart_after_update")?;
        }
        return Err(PySystemExit::new_err(0));
    }
    Ok(())
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add("_ROOT_SUBCOMMAND_HELP", HELP)?;
    export!(
        m,
        console_arguments,
        initialize_console,
        _fall_back_to_headless,
        _pick_run_to_resume,
        check_updates,
        add_config_option,
        add_connection_options,
        add_resume_option,
        wants_resume_picker,
        parse_startup,
        add_version_options,
        cli_parser,
        add_output_options,
        add_budget_options,
        validate_catalog_options,
        validate_output_options
    )
}

/// Explicit roots precede environment entries. Validate all directories
/// before committing the override so an invalid path leaves the profile intact.
#[pyfunction]
fn validate_catalog_options(parser: &Obj<'_>, args: &Obj<'_>) -> PyResult<()> {
    let py = args.py();
    let cli = py.import("strix.interface.cli_args")?;
    let os = py.import("os")?;
    let env = os.getattr("environ")?;
    let roots = args.getattr("skills_dir")?;
    if roots.is_truthy()? {
        let ordered = PyList::empty(py);
        let path = py.import("pathlib")?.getattr("Path")?;
        for item in roots.try_iter()? {
            let raw = item?;
            let dir = path.call1((&raw,))?.call_method0("expanduser")?;
            if !dir.call_method0("is_dir")?.is_truthy()? {
                parser.call_method1(
                    "error",
                    (format!("--skills-dir directory not found: {raw}"),),
                )?;
            }
            ordered.append(dir.str()?)?;
        }
        for item in cli.call_method0("env_skill_dirs")?.try_iter()? {
            let name = item?.str()?;
            if !ordered.contains(&name)? {
                ordered.append(name)?;
            }
        }
        env.set_item(
            cli.getattr("SKILLS_DIR_ENV")?,
            os.getattr("pathsep")?.call_method1("join", (ordered,))?,
        )?;
    }
    let names = cli.call_method1("parse_skill_names", (args.getattr("skills")?,))?;
    args.setattr("skills", &names)?;
    if names.is_truthy()? {
        let error = cli.call_method(
            "validate_requested_skills",
            (names,),
            Some(&kw!(py,"max_skills"=>py.None())),
        )?;
        if error.is_truthy()? {
            parser.call_method1("error", (format!("--skills: {error}"),))?;
        }
    }
    for (option, key) in [
        ("mcp_server", "STRIX_MCP_ONLY"),
        ("mcp_exclude", "STRIX_MCP_EXCLUDE"),
    ] {
        let values = args.getattr(option)?;
        if values.is_truthy()? {
            env.set_item(key, PyString::new(py, ",").call_method1("join", (values,))?)?;
        }
    }
    Ok(())
}

// Preserve option order for argparse help and shell completion.
#[pyfunction]
fn add_config_option(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    let opts = kw!(py,"type"=>py.get_type::<PyString>(),"help"=>"Path to a custom config file (JSON) to use instead of ~/.strix/cli-config.json");
    parser.call_method("add_argument", ("--config",), Some(&opts))?;
    Ok(())
}

#[pyfunction]
fn add_connection_options(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    let opts = kw!(py,"type"=>py.get_type::<PyString>(),"metavar"=>"PATH","help"=>"Path to an MCP servers JSON file to use instead of ~/.strix/mcp-servers.json.");
    parser.call_method("add_argument", ("--mcp-config",), Some(&opts))?;
    for (flag, help) in [
        ("--mcp-server","Use only this MCP connection for the run, by its config name (repeatable). Every other configured connection is skipped."),
        ("--mcp-exclude","Skip this MCP connection for the run, by its config name (repeatable).")
    ] {
        let opts = kw!(py,"action"=>"append","metavar"=>"NAME","help"=>help);
        parser.call_method("add_argument",(flag,),Some(&opts))?;
    }
    Ok(())
}

#[pyfunction]
fn add_resume_option(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    let opts = kw!(py,"type"=>py.get_type::<PyString>(),"nargs"=>"?","const"=>"","metavar"=>"RUN_NAME","help"=>concat!(
        "Resume a prior scan by its run name (the dir under ./strix_runs/). ",
        "Picks up the root + every non-terminal subagent's full LLM history ",
        "and agent topology. Skips fresh run-name generation. Without a ",
        "name, opens a picker of the prior runs."
    ));
    parser.call_method("add_argument", ("-r", "--resume"), Some(&opts))?;
    Ok(())
}

/// A bare resume flag opens the local picker. Headless callers get the
/// saved-run list in the argparse diagnostic instead.
#[pyfunction]
fn wants_resume_picker(parser: &Obj<'_>, args: &Obj<'_>) -> PyResult<bool> {
    if args.getattr("target")?.is_truthy()? || args.getattr("target_list")?.is_truthy()? {
        parser.call_method1(
            "error",
            ("Cannot combine --resume with --target/--target-list. \
            --resume picks up where the prior run left off, including the original target list.",),
        )?;
    }
    if args.getattr("resume")?.call_method0("strip")?.is_truthy()? {
        return Ok(false);
    }
    let py = args.py();
    args.setattr("resume", py.None())?;
    args.setattr("resume_picker", true)?;
    let cli = py.import("strix.interface.cli_args")?;
    if args.getattr("non_interactive")?.is_truthy()? {
        let message = cli.call_method1(
            "resume_run_list_message",
            ("--resume needs a run name in headless mode.",),
        )?;
        parser.call_method1("error", (message,))?;
    }
    if !cli.call_method0("list_run_summaries")?.is_truthy()? {
        let dir = cli.getattr("RUNS_DIR_NAME")?;
        parser.call_method1(
            "error",
            (format!("--resume: no runs in ./{dir} to resume"),),
        )?;
    }
    Ok(true)
}

/// Use fresh containers on every parse, including repeated invocations by
/// the interactive setup UI. Apply config before any setting can be cached.
#[pyfunction]
fn parse_startup<'p>(parser: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = parser.py();
    let args = parser.call_method0("parse_args")?;
    args.setattr("needs_setup", false)?;
    args.setattr("resume_picker", false)?;
    args.setattr("targets_info", PyList::empty(py))?;
    args.setattr("local_sources", PyList::empty(py))?;
    args.setattr("diff_scope", kw!(py,"active"=>false))?;
    args.setattr("run_name", py.None())?;
    let config = args.getattr("config")?;
    if config.is_truthy()? {
        let cli = py.import("strix.interface.cli_args")?;
        let path = cli.call_method1("validate_config_file", (config,))?;
        cli.call_method1("apply_config_override", (path,))?;
    }
    let custom = attr(&args, "mcp_config")?;
    if custom.is_truthy()? {
        let file = py
            .import("pathlib")?
            .call_method1("Path", (&custom,))?
            .call_method0("expanduser")?;
        if !file.call_method0("is_file")?.is_truthy()? {
            parser.call_method1("error", (format!("--mcp-config file not found: {custom}"),))?;
        }
        py.import("os")?
            .getattr("environ")?
            .set_item("STRIX_MCP_CONFIG", file.str()?)?;
    }
    Ok(args)
}

#[test]
fn parses_profiles_with_fresh_containers() -> PyResult<()> {
    Python::attach(|py| {
        let parser = py.import("argparse")?.call_method0("ArgumentParser")?;
        add_config_option(&parser)?;
        add_resume_option(&parser)?;
        let parse = py
            .import("functools")?
            .call_method1("partial", (parser.getattr("parse_args")?, vec!["-r"]))?;
        parser.setattr("parse_args", parse)?;
        let first = parse_startup(&parser)?;
        let next = parse_startup(&parser)?;
        assert!(first.getattr("resume")?.eq("")?);
        for key in ["targets_info", "local_sources", "diff_scope"] {
            assert!(!first.getattr(key)?.is(&next.getattr(key)?));
        }
        Ok(())
    })
}

#[pyfunction]
fn add_version_options(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    let version = py
        .import("strix.interface.cli_args")?
        .call_method0("get_version")?;
    let opts = kw!(py,"action"=>"version","version"=>format!("strix {version}"));
    parser.call_method("add_argument", ("-v", "--version"), Some(&opts))?;
    let opts = kw!(py,"action"=>"store_true","help"=>concat!(
        "Update strix to the latest version and exit. Self-updates the ",
        "standalone binary install; for pip/pipx/uv installs, prints the ",
        "matching upgrade command instead."));
    parser.call_method("add_argument", ("--update",), Some(&opts))?;
    Ok(())
}

#[pyfunction]
fn add_output_options(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    let cli = py.import("strix.interface.cli_args")?;
    let opts = kw!(py,"action"=>"store_true","help"=>concat!(
        "Run in non-interactive mode (no TUI, exits on completion). ",
        "Default is interactive mode with TUI."));
    parser.call_method("add_argument", ("-n", "--non-interactive"), Some(&opts))?;
    let opts = kw!(py,"dest"=>"fail_on","metavar"=>"SEVERITY","default"=>py.None());
    opts.set_item("choices", cli.getattr("FAIL_ON_SEVERITIES")?)?;
    opts.set_item("type", py.get_type::<PyString>().getattr("lower")?)?;
    opts.set_item(
        "help",
        concat!(
            "Headless mode only: exit 2 only when a finding is at or above this severity ",
            "(critical, high, medium, low, info). Lower findings are still written to every ",
            "report artifact. A finding with an unrecognized severity always counts. ",
            "Default: any finding exits 2."
        ),
    )?;
    parser.call_method("add_argument", ("--fail-on",), Some(&opts))?;
    Ok(())
}

#[pyfunction]
fn add_budget_options(parser: &Obj<'_>, default_turns: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    let cli = py.import("strix.interface.cli_args")?;
    let budget = kw!(py,"dest"=>"max_budget_usd","metavar"=>"USD","default"=>py.None());
    budget.set_item("type", cli.getattr("_positive_budget")?)?;
    budget.set_item(
        "help",
        concat!(
            "Maximum LLM cost in USD (> 0). The scan stops cleanly when this limit is reached. ",
            "Graduated wrap-up warnings are sent to all agents as it is approached."
        ),
    )?;
    parser.call_method(
        "add_argument",
        ("--max-budget", "--max-budget-usd"),
        Some(&budget),
    )?;
    let turns = kw!(py,"dest"=>"max_turns","metavar"=>"N","default"=>default_turns);
    turns.set_item("type", cli.getattr("_positive_int")?)?;
    turns.set_item(
        "help",
        concat!(
            "Maximum turns per agent (> 0, default %(default)s). Each agent is force-stopped ",
            "when it reaches this limit, with graduated wrap-up warnings as it is approached."
        ),
    )?;
    parser.call_method("add_argument", ("--max-turns",), Some(&turns))?;
    Ok(())
}

#[pyfunction]
fn validate_output_options(parser: &Obj<'_>, args: &Obj<'_>) -> PyResult<()> {
    let cli = args.py().import("strix.interface.cli_args")?;
    if args.getattr("update")?.is_truthy()? {
        let ok = cli.call_method0("self_update")?.is_truthy()?;
        return Err(PySystemExit::new_err(if ok { 0 } else { 1 }));
    }
    if args.getattr("fail_on")?.is_truthy()?
        && !args.getattr("non_interactive")?.is_truthy()?
        && cli.call_method0("terminal_attached")?.is_truthy()?
    {
        parser.call_method1(
            "error",
            ("--fail-on only applies to headless runs; add -n/--non-interactive.",),
        )?;
    }
    Ok(())
}

// Keep optional argument metadata together. argparse still owns formatting,
// localization, error handling, and the order of entries in --help.
#[pyfunction]
fn cli_parser(py: Python<'_>) -> PyResult<Obj<'_>> {
    let cli = py.import("strix.interface.cli_args")?;
    let argparse = py.import("argparse")?;
    let schema = PyDict::new(py);
    schema.set_item(
        "description",
        "Strix Multi-Agent Cybersecurity Penetration Testing Tool",
    )?;
    schema.set_item(
        "formatter_class",
        argparse.getattr("RawDescriptionHelpFormatter")?,
    )?;
    schema.set_item(
        "epilog",
        r#"
Examples:
  # Web application penetration test
  strix --target https://example.com

  # GitHub repository analysis
  strix --target https://github.com/user/repo
  strix --target git@github.com:user/repo.git

  # Local code analysis
  strix --target ./my-project

  # API spec test (OpenAPI/Swagger file or Postman collection export)
  strix --target ./openapi.yaml --target https://api.example.com
  strix --target ./collection.postman_collection.json

  # Postman collection pulled live by id (needs POSTMAN_API_KEY); optional environment
  strix --target postman://<collection-uuid> --target https://api.example.com
  strix --target "postman://<collection-uuid>?env=<environment-uuid>"

  # Domain penetration test
  strix --target example.com

  # IP address penetration test
  strix --target 192.168.1.42

  # Multiple targets (e.g., white-box testing with source and deployed app)
  strix --target https://github.com/user/repo --target https://example.com
  strix --target ./my-project --target https://staging.example.com --target https://prod.example.com

  # Targets from a file, one target per non-empty, non-comment line
  strix --target-list ./targets.txt

  # Custom instructions (inline)
  strix --target example.com --instruction "Focus on authentication vulnerabilities"

  # Custom instructions (from file)
  strix --target example.com --instruction-file ./instructions.txt
  strix --target https://app.com --instruction-file /path/to/detailed_instructions.md

  # Extra files placed in the sandbox workspace
  strix --target ./my-project --workspace-file ./wordlist.txt
  strix --target https://app.com --workspace-file ./openapi.yaml:specs/openapi.yaml

Strix Cloud:
  strix cloud login
  strix cloud scans start --source . --yes --wait
  strix cloud                      # list every cloud resource

  Run a pentest in Strix Cloud     https://app.strix.ai
  Try Strix Enterprise             https://strix.ai/demo
        "#,
    )?;
    let parser = argparse.call_method("ArgumentParser", (), Some(&schema))?;
    add_version_options(&parser)?;
    let options = PyDict::new(py);
    options.set_item("type", py.get_type::<PyString>())?;
    options.set_item("action", "append")?;
    options.set_item(
        "help",
        concat!(
            "Target to test: URL, repository, local directory path, domain name, IP address, an API ",
            "spec file (OpenAPI/Swagger .json/.yaml or a Postman collection export), or a Postman ",
            "collection by id (postman://<collection-uuid>[?env=<environment-uuid>], needs ",
            "POSTMAN_API_KEY). Local directories are mounted into the sandbox writable. Can be ",
            "specified multiple times for multi-target scans. Fresh runs require --target or ",
            "--target-list."
        ),
    )?;
    parser.call_method("add_argument", ("-t", "--target"), Some(&options))?;
    let options = PyDict::new(py);
    options.set_item("type", py.get_type::<PyString>())?;
    options.set_item("action", "append")?;
    options.set_item("metavar", "PATH")?;
    options.set_item(
        "help",
        concat!(
            "Path to a file containing targets, one per non-empty, non-comment line. Can be specified",
            " multiple times and combined with --target."
        ),
    )?;
    parser.call_method("add_argument", ("--target-list",), Some(&options))?;
    let options = PyDict::new(py);
    options.set_item("type", py.get_type::<PyString>())?;
    options.set_item(
        "help",
        concat!(
            "Custom instructions for the penetration test. This can be specific vulnerability types ",
            "to focus on (e.g., 'Focus on IDOR and XSS'), testing approaches (e.g., 'Perform thorough",
            " authentication testing'), test credentials (e.g., 'Use the following credentials to ",
            "access the app: admin:password123'), or areas of interest (e.g., 'Check login API ",
            "endpoint for security issues')."
        ),
    )?;
    parser.call_method("add_argument", ("--instruction",), Some(&options))?;
    let options = PyDict::new(py);
    options.set_item("type", py.get_type::<PyString>())?;
    options.set_item(
        "help",
        concat!(
            "Path to a file containing detailed custom instructions for the penetration test. Use ",
            "this option when you have lengthy or complex instructions saved in a file (e.g., ",
            "'--instruction-file ./detailed_instructions.txt')."
        ),
    )?;
    parser.call_method("add_argument", ("--instruction-file",), Some(&options))?;
    let options = PyDict::new(py);
    options.set_item("type", py.get_type::<PyString>())?;
    options.set_item("metavar", "NAMES")?;
    options.set_item(
        "help",
        concat!(
            "Comma-separated skills to load into the root agent before the scan starts (for example ",
            "'--skills idor,mass_assignment,custom/my_method'). Use the bare name or ",
            "'<category>/<name>'. Unknown names stop the run and list the available skills."
        ),
    )?;
    parser.call_method("add_argument", ("--skills",), Some(&options))?;
    let options = PyDict::new(py);
    options.set_item("dest", "skills_dir")?;
    options.set_item("action", "append")?;
    options.set_item("metavar", "PATH")?;
    options.set_item(
        "help",
        format!(
            concat!(
        "Directory with extra skills, in the same '<category>/<name>.md' layout as the ",
        "built-in set. Repeat the option for more directories. A skill with the same path as ",
        "a built-in skill replaces it. Also read from the {} environment variable."
    ),
            cli.getattr("SKILLS_DIR_ENV")?
        ),
    )?;
    parser.call_method("add_argument", ("--skills-dir",), Some(&options))?;
    let options = PyDict::new(py);
    options.set_item("type", py.get_type::<PyString>())?;
    options.set_item("action", "append")?;
    options.set_item("metavar", "PATH[:DEST]")?;
    options.set_item(
        "help",
        concat!(
            "Place a file from this machine into the sandbox workspace before the scan starts, for ",
            "example a wordlist, an API specification, or notes. Repeat the option for more files. ",
            "DEST is the path inside /workspace and defaults to the file name (for example ",
            "'--workspace-file ./wordlist.txt:lists/wordlist.txt'). Strix copies the file into the ",
            "sandbox, outside every target directory. The agent can edit the copy. The file on this ",
            "machine does not change."
        ),
    )?;
    parser.call_method("add_argument", ("--workspace-file",), Some(&options))?;
    add_output_options(&parser)?;
    let options = PyDict::new(py);
    options.set_item("type", py.get_type::<PyString>())?;
    options.set_item("choices", PyList::new(py, ["quick", "standard", "deep"])?)?;
    options.set_item("default", "deep")?;
    options.set_item(
        "help",
        concat!(
            "Scan mode: 'quick' for fast CI/CD checks, 'standard' for routine testing, 'deep' for ",
            "thorough security reviews (default). Default: deep."
        ),
    )?;
    parser.call_method("add_argument", ("-m", "--scan-mode"), Some(&options))?;
    let options = PyDict::new(py);
    options.set_item("type", py.get_type::<PyString>())?;
    options.set_item("choices", PyList::new(py, ["auto", "diff", "full"])?)?;
    options.set_item("default", "auto")?;
    options.set_item(
        "help",
        concat!(
            "Scope mode for code targets: 'auto' enables PR diff-scope in CI/headless runs, 'diff' ",
            "forces changed-files scope, 'full' disables diff-scope."
        ),
    )?;
    parser.call_method("add_argument", ("--scope-mode",), Some(&options))?;
    let options = PyDict::new(py);
    options.set_item("type", py.get_type::<PyString>())?;
    options.set_item(
        "help",
        concat!(
            "Target branch or commit to compare against (e.g., origin/main). Defaults to the ",
            "repository's default branch."
        ),
    )?;
    parser.call_method("add_argument", ("--diff-base",), Some(&options))?;
    add_config_option(&parser)?;
    add_connection_options(&parser)?;
    add_budget_options(&parser, &cli.getattr("DEFAULT_MAX_TURNS")?)?;
    add_resume_option(&parser)?;
    Ok(parser)
}

#[test]
fn help_exit_does_not_start_imports_or_background_checks() -> PyResult<()> {
    Python::attach(|py| {
        let host = py.import("unittest.mock")?.call_method0("Mock")?;
        let exit = py.import("builtins")?.call_method1("SystemExit", (0,))?;
        host.getattr("display")?
            .getattr("initialize_console")?
            .setattr("side_effect", &exit)?;
        assert!(console_arguments(&host).unwrap_err().value(py).is(exit));
        for key in [
            "start_import_warmup",
            "parse_arguments",
            "_pick_run_to_resume",
        ] {
            host.getattr(key)?.call_method0("assert_not_called")?;
        }
        host.getattr("display")?
            .getattr("check_updates")?
            .call_method0("assert_not_called")?;
        Ok(())
    })
}
