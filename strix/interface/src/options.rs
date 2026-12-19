//! CLI configuration diagnostics. Preserve argparse conversion and error types.
use crate::api::*;

fn argument_error(py: Python<'_>, message: &str) -> PyResult<PyErr> {
    Ok(PyErr::from_value(
        py.import("argparse")?
            .call_method1("ArgumentTypeError", (message,))?,
    ))
}

fn parse<'p>(value: &Obj<'p>, kind: &str) -> PyResult<Obj<'p>> {
    let py = value.py();
    match py.import("builtins")?.call_method1(kind, (value,)) {
        Err(e) if e.is_instance_of::<PyValueError>(py) => {
            let err = argument_error(py, &format!("invalid {kind} value: {}", value.repr()?))?;
            err.set_cause(py, Some(e));
            Err(err)
        }
        result => result,
    }
}

#[pyfunction]
fn _positive_budget(value: &Obj<'_>) -> PyResult<f64> {
    let number = parse(value, "float")?.extract::<f64>()?;
    if number.is_finite() && number > 0.0 {
        return Ok(number);
    }
    Err(argument_error(
        value.py(),
        "must be a finite number greater than 0",
    )?)
}

#[pyfunction]
fn _positive_int<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    let number = parse(value, "int")?;
    if number.gt(0)? {
        return Ok(number);
    }
    Err(argument_error(
        value.py(),
        "must be an integer greater than 0",
    )?)
}

#[pyfunction]
fn terminal_attached(py: Python<'_>) -> PyResult<bool> {
    let term = env(py, "TERM")?;
    if !term.is_none() && text(&term)?.trim().eq_ignore_ascii_case("dumb") {
        return Ok(false);
    }
    let sys = py.import("sys")?;
    for name in ["stdin", "stdout"] {
        let stream = sys.getattr(name)?;
        if !stream.hasattr("isatty")? || !stream.call_method0("isatty")?.is_truthy()? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[pyfunction(signature=(raw))]
fn parse_skill_names(raw: Option<&str>) -> Vec<&str> {
    let mut seen = std::collections::HashSet::new();
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && seen.insert(*s))
        .collect()
}

fn config_error<T>(console: &Obj<'_>, message: &str) -> PyResult<T> {
    say(console, &format!("[bold red]Error:[/] {message}"))?;
    Err(PySystemExit::new_err(1))
}

#[pyfunction]
fn validate_config_file<'p>(config_path: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = config_path.py();
    let c = console(py)?;
    let path = py.import("pathlib")?.call_method1("Path", (config_path,))?;
    if !path.call_method0("exists")?.is_truthy()? {
        return config_error(&c, &format!("Config file not found: {config_path}"));
    }
    if !path.getattr("suffix")?.eq(".json")? {
        return config_error(&c, "Config file must be a .json file");
    }
    let json = py.import("json")?;
    let raw = path.call_method("read_text", (), Some(&kw!(py,"encoding"=>"utf-8")))?;
    let data = match json.call_method1("loads", (raw,)) {
        Err(e) if e.is_instance(py, &json.getattr("JSONDecodeError")?) => {
            return config_error(&c, &format!("Invalid JSON in config file: {}", e.value(py)));
        }
        result => result?,
    };
    if !data.is_instance_of::<PyDict>() {
        return config_error(&c, "Config file must contain a JSON object");
    }
    if !get(&data, "env")?.is_instance_of::<PyDict>() {
        return config_error(&c, "Config file must have an 'env' object");
    }
    Ok(path)
}

#[pyfunction]
fn _missing_web_search_vars(integrations: &Obj<'_>) -> PyResult<Vec<&'static str>> {
    let provider = integrations.getattr("web_search_provider")?;
    let exa = || integrations.getattr("exa_api_key")?.is_truthy();
    let perplexity = || integrations.getattr("perplexity_api_key")?.is_truthy();
    Ok(if provider.eq("exa")? {
        if exa()? {
            vec![]
        } else {
            vec!["EXA_API_KEY"]
        }
    } else if provider.eq("perplexity")? {
        if perplexity()? {
            vec![]
        } else {
            vec!["PERPLEXITY_API_KEY"]
        }
    } else if exa()? || perplexity()? {
        vec![]
    } else {
        vec!["EXA_API_KEY", "PERPLEXITY_API_KEY"]
    })
}

fn invalid(m: &Module<'_>, code: &str) -> PyResult<()> {
    m.call_method1("report_error", (code,))?;
    Err(PySystemExit::new_err(1))
}

#[pyfunction]
fn validate_environment(py: Python<'_>) -> PyResult<()> {
    let m = py.import("strix.interface.environment")?;
    let logger = m.getattr("logger")?;
    logger.call_method1("info", ("Validating environment",))?;
    let c = m.call_method0("Console")?;
    let settings = m.call_method0("load_settings")?;
    let llm = settings.getattr("llm")?;
    let model = llm.getattr("model")?;
    let codex = m.getattr("codex")?;
    if codex
        .call_method1("subscription_model", (&model,))?
        .is_truthy()?
    {
        if !codex.call_method0("is_authenticated")?.is_truthy()? {
            say(&c,&format!("[red]STRIX_LLM={model} uses your ChatGPT subscription, but you're not signed in.[/] Run [cyan]strix auth login chatgpt[/] first."))?;
            return invalid(&m, "subscription_not_signed_in");
        }
        logger.call_method1("info", ("Environment OK (ChatGPT subscription)",))?;
        return Ok(());
    }
    let optional = PyList::empty(py);
    for (key, var) in [("api_key", "LLM_API_KEY"), ("api_base", "LLM_API_BASE")] {
        if !llm.getattr(key)?.is_truthy()? {
            optional.append(var)?;
        }
    }
    let missing = m.call_method1(
        "_missing_web_search_vars",
        (settings.getattr("integrations")?,),
    )?;
    optional.call_method1("extend", (missing,))?;
    if !model.is_truthy()? {
        let required = PyList::new(py, ["STRIX_LLM"])?;
        let panel = m
            .getattr("display")?
            .call_method1("missing_config_panel", (&required, &optional))?;
        logger.call_method1("debug", ("Missing required env vars: %s", required))?;
        say(&c, "\n")?;
        c.call_method1("print", (panel,))?;
        c.call_method0("print")?;
        return invalid(&m, "missing_required_config");
    }
    let detail = if optional.is_empty() {
        PyString::new(py, "none").into_any()
    } else {
        optional.into_any()
    };
    logger.call_method1("info", ("Environment OK (optional missing: %s)", detail))?;
    Ok(())
}

#[pyfunction]
fn check_docker_installed(py: Python<'_>) -> PyResult<()> {
    let m = py.import("strix.interface.environment")?;
    let logger = m.getattr("logger")?;
    if py
        .import("shutil")?
        .call_method1("which", ("docker",))?
        .is_none()
    {
        logger.call_method1("debug", ("Docker CLI not found in PATH",))?;
        let panel = m.getattr("display")?.call_method0("docker_missing_panel")?;
        m.call_method0("Console")?
            .call_method1("print", ("\n", panel, "\n"))?;
        return invalid(&m, "docker_not_installed");
    }
    logger.call_method1("debug", ("Docker CLI present",))?;
    Ok(())
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(
        m,
        _positive_budget,
        _positive_int,
        parse_skill_names,
        terminal_attached,
        validate_config_file,
        _missing_web_search_vars,
        validate_environment,
        check_docker_installed
    )
}

#[test]
fn numeric_options_keep_argparse_errors() -> PyResult<()> {
    Python::attach(|py| {
        let kind = py.import("argparse")?.getattr("ArgumentTypeError")?;
        for s in ["0", "-1", "nan", "inf", "no"] {
            let value = PyString::new(py, s);
            assert!(_positive_budget(&value).unwrap_err().is_instance(py, &kind));
            assert!(_positive_int(&value).unwrap_err().is_instance(py, &kind));
        }
        assert_eq!(_positive_budget(&PyString::new(py, " 0.5 "))?, 0.5);
        assert!(_positive_int(&PyString::new(py, "2_000"))?.eq(2000)?);
        assert_eq!(parse_skill_names(Some(" a,, b ,a,c ")), ["a", "b", "c"]);
        Ok(())
    })
}
