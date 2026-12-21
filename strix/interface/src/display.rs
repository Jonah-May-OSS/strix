use crate::api::*;
use pyo3::types::PyInt;

#[pyfunction]
fn get_version(py: Python<'_>) -> PyResult<String> {
    match py
        .import("importlib.metadata")
        .and_then(|m| m.call_method1("version", ("strix-agent",)))
    {
        Ok(v) => v.extract(),
        Err(e) if e.is_instance_of::<PyException>(py) => Ok("unknown".into()),
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn resume_run_list_message(py: Python<'_>, lead: &str) -> PyResult<String> {
    let cli = py.import("strix.interface.cli_args")?;
    let runs = cli.call_method0("list_run_summaries")?;
    let folder = cli.getattr("RUNS_DIR_NAME")?;
    if !runs.is_truthy()? {
        return Ok(format!("{lead} There are no runs in ./{folder}."));
    }
    let mut name_width = 0;
    let mut status_width = 0;
    let mut rows = Vec::new();
    for row in runs.try_iter()? {
        let row = row?;
        let name = text(&row.getattr("run_name")?)?;
        let status = text(&row.getattr("status")?)?;
        let started = text(&row.getattr("started_at")?)?
            .chars()
            .take(19)
            .collect::<String>();
        let target = text(&row.getattr("target")?)?;
        name_width = name_width.max(name.chars().count());
        status_width = status_width.max(status.chars().count());
        rows.push((name, status, started, target));
    }
    let mut out = format!("{lead} Runs in ./{folder}:");
    for (name, status, started, target) in rows {
        out.push_str(
            format!("\n  {name:<name_width$}  {status:<status_width$}  {started:<19}  {target}")
                .trim_end(),
        );
    }
    Ok(out)
}

#[pyfunction]
fn _revision_count(report: &Obj<'_>) -> PyResult<usize> {
    let history = get(report, "update_history")?;
    Ok(history.cast::<PyList>().map_or(0, |list| list.len()))
}

#[pyfunction(signature=(model,metadata))]
fn _effort_fraction(model: Option<&str>, metadata: &Obj<'_>) -> PyResult<String> {
    let Some(model) = model.filter(|v| !v.is_empty()) else {
        return Ok(String::new());
    };
    if !get(metadata, "model")?.eq(model)? {
        return Ok(String::new());
    }
    let levels = metadata
        .py()
        .import("strix.interface.tui.runtime")?
        .call_method0("load_settings")?
        .getattr("llm")?
        .getattr("effort_models")?;
    let count = levels.len()?;
    let effort = get(metadata, "effort")?;
    if effort.is_instance_of::<PyInt>() {
        if let Ok(i) = effort.extract::<usize>() {
            if i > 0 && i <= count && levels.get_item(i - 1)?.eq(model)? {
                return Ok(format!("{i}/{count}"));
            }
        }
    }
    if levels.call_method1("count", (model,))?.eq(1)? {
        let index = levels.call_method1("index", (model,))?.extract::<usize>()?;
        return Ok(format!("{}/{count}", index + 1));
    }
    Ok(String::new())
}

#[pyfunction]
fn update_layer_status(
    layers_info: &Map<'_>,
    layer_id: &Obj<'_>,
    layer_status: &str,
) -> PyResult<()> {
    let symbol =
        if layer_status.contains("Pull complete") || layer_status.contains("Already exists") {
            "✓"
        } else if layer_status.contains("Downloading") {
            "↓"
        } else if layer_status.contains("Extracting") {
            "📦"
        } else if layer_status.contains("Waiting") {
            "⏳"
        } else {
            "•"
        };
    layers_info.set_item(layer_id, symbol)
}

#[pyfunction]
fn process_pull_line(
    line: &Map<'_>,
    layers_info: &Map<'_>,
    status: &Obj<'_>,
    last_update: &str,
) -> PyResult<String> {
    let Some(value) = line.get_item("status")? else {
        return Ok(last_update.into());
    };
    let value = value.extract::<String>()?;
    if let Some(id) = line.get_item("id")? {
        update_layer_status(layers_info, &id, &value)?;
        let mut completed = 0;
        for (_, symbol) in layers_info.iter() {
            if symbol.eq("✓")? {
                completed += 1;
            }
        }
        let msg = format!(
            "[bold cyan]Progress: {completed}/{} layers complete",
            layers_info.len()
        );
        if msg != last_update {
            status.call_method1("update", (&msg,))?;
            return Ok(msg);
        }
    } else {
        for (token, label) in [
            ("Pulling from", "Fetching image manifest"),
            ("Digest:", "Verifying image"),
            ("Status:", "Finalizing"),
        ] {
            if value.contains(token) {
                status.call_method1("update", (format!("[bold cyan]{label}..."),))?;
                break;
            }
        }
    }
    Ok(last_update.into())
}

#[pyfunction(signature=(text,max_length=32))]
fn _slugify_for_run_name(text: &str, max_length: isize) -> String {
    let mut slug = String::new();
    let mut separator = false;
    for c in text.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            if separator && !slug.is_empty() {
                slug.push('-');
            }
            slug.push(c);
            separator = false;
        } else {
            separator = true;
        }
    }
    let end = if max_length < 0 {
        slug.len().saturating_sub(max_length.unsigned_abs())
    } else {
        max_length as usize
    };
    slug.truncate(end);
    let trimmed = slug.trim_end_matches('-');
    if trimmed.is_empty() {
        "pentest".into()
    } else {
        trimmed.into()
    }
}

pub fn register(parent: &Module<'_>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "strix.interface.display")?;
    crate::callbacks::register(&m)?;
    crate::panels::register(&m)?;
    crate::model_check::register(&m)?;
    crate::options::register(&m)?;
    crate::startup::register(&m)?;
    crate::records::register(&m)?;
    crate::cloud_display::register(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item("strix.interface.display", &m)?;
    parent.add("display", &m)?;
    export!(
        &m,
        get_version,
        package_version,
        _open_output_sink,
        _dest,
        _metavar,
        is_binary_install,
        get_install_method,
        get_upgrade_command,
        resume_run_list_message,
        _revision_count,
        _effort_fraction,
        update_layer_status,
        process_pull_line,
        _slugify_for_run_name,
        generate_run_name,
        _derive_target_label_for_run_name
    )
}

#[test]
fn slug_boundaries() {
    assert_eq!(
        _slugify_for_run_name("  ExAmple...Run α ", 32),
        "example-run"
    );
    assert_eq!(_slugify_for_run_name("a b", 2), "a");
    assert_eq!(_slugify_for_run_name("ü", 32), "pentest");
}

#[pyfunction]
fn package_version(py: Python<'_>) -> PyResult<Obj<'_>> {
    let metadata = py.import("importlib.metadata")?;
    match metadata.call_method1("version", ("strix-agent",)) {
        Err(e) if e.is_instance(py, &metadata.getattr("PackageNotFoundError")?) => {
            Ok(PyString::new(py, "dev").into_any())
        }
        other => other,
    }
}

#[pyfunction]
pub(super) fn _open_output_sink(py: Python<'_>) -> PyResult<Obj<'_>> {
    let path = py
        .import("pathlib")?
        .call_method1("Path", (py.import("os")?.getattr("devnull")?,))?;
    path.call_method(
        "open",
        ("a",),
        Some(&kw!(py,"buffering"=>1,"encoding"=>"utf-8")),
    )
}

fn separated(name: &str) -> String {
    let mut result = String::with_capacity(name.len());
    let mut boundary = false;
    for c in name.chars() {
        if boundary && c.is_ascii_uppercase() {
            result.push('_')
        }
        result.push(c);
        boundary = c.is_ascii_lowercase() || c.is_ascii_digit();
    }
    result
}
#[pyfunction]
pub(super) fn _dest(name: &str) -> String {
    separated(name).to_lowercase()
}
#[pyfunction]
pub(super) fn _metavar(name: &str) -> String {
    separated(name).to_uppercase()
}

#[pyfunction]
fn is_binary_install(py: Python<'_>) -> PyResult<bool> {
    attr(py.import("sys")?.as_any(), "frozen")?.is_truthy()
}

fn installation(py: Python<'_>) -> PyResult<Obj<'_>> {
    let update = py.import("strix.interface.update_check")?;
    update.call_method1(
        "_installation",
        (
            update.call_method0("is_binary_install")?,
            py.import("sys")?.getattr("prefix")?,
        ),
    )
}

#[pyfunction]
fn get_install_method(py: Python<'_>) -> PyResult<Obj<'_>> {
    installation(py)?.get_item(0)
}

#[pyfunction(signature=(method=None))]
fn get_upgrade_command<'p>(py: Python<'p>, method: Option<&str>) -> PyResult<Obj<'p>> {
    let plan = installation(py)?;
    let commands = plan.get_item(1)?;
    match method.filter(|s| !s.is_empty()) {
        Some(v) => commands.get_item(v),
        None => commands.get_item(plan.get_item(0)?),
    }
}

// Display labels only. Keep the input records unchanged.
fn label_for_path(value: &Obj<'_>, part: &str) -> PyResult<String> {
    let py = value.py();
    match py
        .import("pathlib")?
        .call_method1("Path", (value,))
        .and_then(|v| v.getattr(part))
    {
        Ok(label) if label.is_truthy()? => text(&label),
        Err(err) if !err.is_instance_of::<PyException>(py) => Err(err),
        _ => text(value),
    }
}

#[pyfunction(signature=(targets_info))]
fn _derive_target_label_for_run_name(targets_info: Option<&Obj<'_>>) -> PyResult<String> {
    let Some(rows) = targets_info else {
        return Ok("pentest".into());
    };
    if !rows.is_truthy()? {
        return Ok("pentest".into());
    }
    let py = rows.py();
    let first = rows.get_item(0)?;
    let details = get(&first, "details")?;
    let original = field(&first, "original")?;
    let detail = |key: &str| -> PyResult<Obj<'_>> {
        if details.is_truthy()? {
            details.call_method1("get", (key, &original))
        } else {
            Ok(PyString::new(py, &original).into_any())
        }
    };
    match field(&first, "type")?.as_str() {
        "web_application" => {
            let url = detail("target_url")?;
            match py.import("urllib.parse")?.call_method1("urlparse", (&url,)) {
                Ok(parsed) => {
                    for key in ["netloc", "path"] {
                        let label = parsed.getattr(key)?;
                        if label.is_truthy()? {
                            return text(&label);
                        }
                    }
                }
                Err(e) if e.is_instance_of::<PyException>(py) => (),
                Err(e) => return Err(e),
            }
            text(&url)
        }
        "repository" => {
            let repo = detail("target_repo")?;
            let parsed = py
                .import("urllib.parse")?
                .call_method1("urlparse", (&repo,))?;
            let path = parsed.getattr("path")?;
            let path = if path.is_truthy()? {
                text(&path)?
            } else {
                text(&repo)?
            };
            let name = path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(&path);
            Ok(name.strip_suffix(".git").unwrap_or(name).into())
        }
        "local_code" => label_for_path(&detail("target_path")?, "name"),
        "ip_address" => {
            let ip = detail("target_ip")?;
            if ip.is_truthy()? {
                text(&ip)
            } else {
                Ok(original)
            }
        }
        "api_spec" if details.is_truthy()? && get(&details, "source")?.eq("postman_api")? => {
            Ok("postman-collection".into())
        }
        "api_spec" => label_for_path(&detail("target_spec")?, "stem"),
        _ if original.is_empty() => Ok("pentest".into()),
        _ => Ok(original),
    }
}

#[pyfunction(signature=(targets_info=None))]
fn generate_run_name(py: Python<'_>, targets_info: Option<&Obj<'_>>) -> PyResult<String> {
    let label = _derive_target_label_for_run_name(targets_info)?;
    let slug = _slugify_for_run_name(&label, 32);
    let suffix = py.import("secrets")?.call_method1("token_hex", (2,))?;
    Ok(format!("{slug}_{suffix}"))
}

#[test]
fn report_names_use_first_display_label() -> PyResult<()> {
    Python::attach(|py| {
        assert_eq!(_derive_target_label_for_run_name(None)?, "pentest");
        for (kind, source, label) in [
            (
                "repository",
                "https://example.invalid/team/sample.git/",
                "sample",
            ),
            ("api_spec", "folder/sample.json", "sample"),
            (
                "web_application",
                "https://example.invalid:443/demo",
                "example.invalid:443",
            ),
            ("local_code", "folder/test", "test"),
            ("ip_address", "192.0.2.1", "192.0.2.1"),
        ] {
            let row = kw!(py,"type"=>kind,"original"=>source);
            let rows = PyList::new(py, [row])?;
            assert_eq!(_derive_target_label_for_run_name(Some(&rows))?, label);
        }
        Ok(())
    })
}
