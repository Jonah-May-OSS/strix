//! Docker host safeguards. Resource caps are opt-in. Rotate logs by default
//! to keep sustained stdout traffic from filling the host disk.
use super::*;
use pyo3::exceptions::PyValueError;

type Map<'p> = Bound<'p, PyDict>;

fn setting(env: &Obj<'_>, key: &str, default: &str) -> PyResult<String> {
    env.call_method1("get", (key, default))?
        .call_method0("strip")?
        .extract()
}

fn nano_cpus(cpus: f64) -> Option<i64> {
    let nano = (cpus * 1_000_000_000.0).trunc();
    // i64::MAX rounds up to 2^63 in a double. Reject that endpoint.
    (1.0..i64::MAX as f64)
        .contains(&nano)
        .then_some(nano as i64)
}

fn resources(options: &Map<'_>, env: &Obj<'_>) -> PyResult<()> {
    let py = options.py();
    for (key, field) in [
        ("STRIX_SANDBOX_MEM_LIMIT", "mem_limit"),
        ("STRIX_SANDBOX_SHM_SIZE", "shm_size"),
    ] {
        let value = setting(env, key, "")?;
        if !value.is_empty() {
            options.set_item(field, value)?;
        }
    }
    let builtins = py.import("builtins")?;
    for (key, kind) in [
        ("STRIX_SANDBOX_CPUS", "float"),
        ("STRIX_SANDBOX_PIDS_LIMIT", "int"),
    ] {
        let value = setting(env, key, "")?;
        if value.is_empty() {
            continue;
        }
        // Retain the SDK adapter's numeric grammar, including separators.
        let number = match builtins.call_method1(kind, (value,)) {
            Err(e) if e.is_instance_of::<PyValueError>(py) => continue,
            other => other?,
        };
        if kind == "int" {
            options.set_item("pids_limit", number)?;
        } else if let Some(limit) = nano_cpus(number.extract()?) {
            options.set_item("nano_cpus", limit)?;
        }
    }
    Ok(())
}

fn logs(options: &Map<'_>, env: &Obj<'_>) -> PyResult<()> {
    let py = options.py();
    let size = setting(env, "STRIX_SANDBOX_LOG_MAX_SIZE", "50m")?;
    if matches!(
        size.to_ascii_lowercase().as_str(),
        "0" | "off" | "none" | "unlimited"
    ) {
        return Ok(());
    }
    let count = setting(env, "STRIX_SANDBOX_LOG_MAX_FILE", "3")?;
    let config = PyDict::new(py);
    config.set_item("max-size", size)?;
    config.set_item("max-file", if count.is_empty() { "3" } else { &count })?;
    let class = py.import("docker.types")?.getattr("LogConfig")?;
    let args = PyDict::new(py);
    args.set_item("type", class.getattr("types")?.getattr("JSON")?)?;
    args.set_item("config", config)?;
    options.set_item("log_config", class.call((), Some(&args))?)
}

fn labels(options: &Map<'_>, env: &Obj<'_>) -> PyResult<()> {
    let id = env.call_method1("get", ("STRIX_RUN_ID",))?;
    if !id.is_truthy()? {
        return Ok(());
    }
    let labels = options.call_method1("setdefault", ("labels", PyDict::new(options.py())))?;
    let Ok(labels) = labels.cast::<PyDict>() else {
        return Ok(());
    };
    labels.set_item("strix-run-id", id)?;
    let kind = env.call_method1("get", ("STRIX_RUN_TYPE",))?;
    if kind.is_truthy()? {
        labels.set_item("strix-run-type", kind)?;
    }
    Ok(())
}

#[pyfunction]
fn _apply_resource_limits(create_kwargs: &Map<'_>) -> PyResult<()> {
    resources(
        create_kwargs,
        &create_kwargs.py().import("os")?.getattr("environ")?,
    )
}
#[pyfunction]
fn _apply_log_limits(create_kwargs: &Map<'_>) -> PyResult<()> {
    logs(
        create_kwargs,
        &create_kwargs.py().import("os")?.getattr("environ")?,
    )
}
#[pyfunction]
fn _apply_run_labels(create_kwargs: &Map<'_>) -> PyResult<()> {
    labels(
        create_kwargs,
        &create_kwargs.py().import("os")?.getattr("environ")?,
    )
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_apply_resource_limits, m)?)?;
    m.add_function(wrap_pyfunction!(_apply_log_limits, m)?)?;
    m.add_function(wrap_pyfunction!(_apply_run_labels, m)?)
}

#[test]
fn reject_invalid_and_out_of_range_cpu_caps() {
    for value in [0., -1., 0.0000000001, f64::NAN, f64::INFINITY, 1e20] {
        assert_eq!(nano_cpus(value), None);
    }
    assert_eq!(nano_cpus(0.75), Some(750_000_000));
}

#[test]
fn defaults_rotate_logs_without_touching_resource_caps() -> PyResult<()> {
    Python::attach(|py| {
        let env = PyDict::new(py);
        let options = PyDict::new(py);
        resources(&options, &env)?;
        labels(&options, &env)?;
        assert!(options.is_empty());
        logs(&options, &env)?;
        let config = options.as_any().get_item("log_config")?;
        assert!(config.get_item("Type")?.eq("json-file")?);
        let limits = config.get_item("Config")?;
        assert!(limits.get_item("max-size")?.eq("50m")?);
        assert!(limits.get_item("max-file")?.eq("3")?);
        Ok(())
    })
}

#[test]
fn host_overrides_preserve_unrelated_settings() -> PyResult<()> {
    Python::attach(|py| {
        let env = PyDict::new(py);
        let options = PyDict::new(py);
        for (key, value) in [
            ("STRIX_SANDBOX_LOG_MAX_SIZE", " Off "),
            ("STRIX_SANDBOX_MEM_LIMIT", " 1g "),
            ("STRIX_SANDBOX_PIDS_LIMIT", " 1_200 "),
            ("STRIX_SANDBOX_CPUS", "NaN"),
            ("STRIX_RUN_ID", "abc"),
        ] {
            env.set_item(key, value)?;
        }
        options.set_item("nano_cpus", 12)?;
        resources(&options, &env)?;
        logs(&options, &env)?;
        labels(&options, &env)?;
        assert!(!options.contains("log_config")?);
        assert!(options.as_any().get_item("nano_cpus")?.eq(12)?);
        assert!(options.as_any().get_item("mem_limit")?.eq("1g")?);
        assert!(options.as_any().get_item("pids_limit")?.eq(1200)?);
        assert!(options
            .as_any()
            .get_item("labels")?
            .get_item("strix-run-id")?
            .eq("abc")?);
        Ok(())
    })
}
