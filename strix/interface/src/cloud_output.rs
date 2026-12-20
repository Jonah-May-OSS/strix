//! Local terminal and file handling for managed CLI responses.
use crate::api::*;
use pyo3::exceptions::{PyFileExistsError, PyUnicodeDecodeError};

fn usage(py: Python<'_>, message: &str) -> PyResult<PyErr> {
    let h = http(py)?;
    Ok(PyErr::from_value(h.call_method(
        "CloudError",
        (message,),
        Some(&kw!(py,"exit_code"=>h.getattr("EXIT_USAGE")?)),
    )?))
}
fn caused(py: Python<'_>, error: PyErr, cause: PyErr) -> PyErr {
    error.set_cause(py, Some(cause));
    error
}

#[pyfunction]
fn _positive_seconds(value: &Obj<'_>) -> PyResult<f64> {
    let py = value.py();
    let invalid = |message: &str| -> PyResult<PyErr> {
        Ok(PyErr::from_value(
            py.import("argparse")?
                .call_method1("ArgumentTypeError", (message,))?,
        ))
    };
    let seconds = match py.import("builtins")?.call_method1("float", (value,)) {
        Err(e) if e.is_instance_of::<PyValueError>(py) => {
            return Err(caused(py, invalid("must be a number greater than 0")?, e))
        }
        result => result?.extract::<f64>()?,
    };
    if !seconds.is_finite() || seconds <= 0.0 {
        return Err(invalid("must be a finite number greater than 0")?);
    }
    Ok(seconds)
}

fn audit(cmd: &Obj<'_>, format: &str) -> PyResult<bool> {
    Ok(
        matches!(format, "csv" | "ndjson" | "jsonl" | "snowflake" | "splunk")
            && cmd.getattr("method")?.eq("GET")?
            && cmd.getattr("path")?.eq("/audit")?,
    )
}
#[pyfunction]
fn _audit_export_format(cmd: &Obj<'_>, query: &Obj<'_>) -> PyResult<Option<String>> {
    let value = get(query, "format")?;
    if !value.is_instance_of::<PyString>() {
        return Ok(None);
    }
    let format = value
        .call_method0("strip")?
        .call_method0("lower")?
        .extract::<String>()?;
    Ok(audit(cmd, &format)?.then_some(format))
}

fn contains_secret(value: &Obj<'_>, keys: &[&str], depth: u8) -> PyResult<bool> {
    if depth > 2 {
        return Ok(false);
    }
    let Ok(fields) = value.cast::<PyDict>() else {
        return Ok(false);
    };
    for key in keys {
        if let Some(v) = fields.get_item(*key)? {
            if !v.is_none() && !v.eq("")? {
                return Ok(true);
            }
        }
    }
    for (_, item) in fields.iter() {
        if contains_secret(&item, keys, depth + 1)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
fn _one_time_secret_warning(
    cmd: &Obj<'_>,
    args: &Obj<'_>,
    result: &Obj<'_>,
) -> PyResult<Option<&'static str>> {
    let path = cmd.getattr("path")?.extract::<String>()?;
    let post = cmd.getattr("method")?.eq("POST")?;
    if post && path == "/tokens" && contains_secret(result, &["token", "api_token", "secret"], 0)? {
        return Ok(Some(
            "This API token is shown only once. Store it securely before leaving this output.",
        ));
    }
    if path.starts_with("/webhooks")
        && contains_secret(result, &["secret", "signing_secret", "webhook_secret"], 0)?
    {
        return Ok(Some("This webhook signing secret is shown only once. Store it securely before leaving this output."));
    }
    if path.starts_with("/connectors")
        && (post || attr(args, "include_command")?.is_truthy()?)
        && contains_secret(
            result,
            &["command", "enrollment_command", "docker_command", "token"],
            0,
        )?
    {
        return Ok(Some("This connector enrollment command contains one-time credentials. Store it securely and do not share it."));
    }
    Ok(None)
}

fn binary_stdout(cmd: &Obj<'_>, format: &str) -> PyResult<bool> {
    Ok(!tty(cmd.py(), "stdout")? && (cmd.getattr("binary")?.is_truthy()? || audit(cmd, format)?))
}

#[pyfunction]
fn _uses_raw_binary_stdout(cmd: &Obj<'_>, args: &Obj<'_>) -> PyResult<bool> {
    if attr(args, "json")?.is_truthy()? || attr(args, "output")?.is_truthy()? {
        return Ok(false);
    }
    let value = attr(args, "format")?;
    let format = if value.is_truthy()? {
        text(&value)?.trim().to_lowercase()
    } else {
        String::new()
    };
    binary_stdout(cmd, &format)
}

// Before parsing, diagnostics must not corrupt a redirected binary stream.
#[pyfunction]
fn _argv_uses_raw_binary_stdout(cmd: &Obj<'_>, argv: &Bound<'_, PyList>) -> PyResult<bool> {
    let mut format = String::new();
    for (index, arg) in argv.iter().enumerate() {
        let arg = arg.cast::<PyString>()?.to_string_lossy();
        if arg == "--json"
            || arg.starts_with("--json=")
            || arg.strip_prefix("--output=").is_some_and(|s| !s.is_empty())
        {
            return Ok(false);
        }
        if let Some(value) = arg.strip_prefix("--format=") {
            format = value.to_lowercase();
        }
        if index + 1 < argv.len() {
            if arg == "--output"
                && !argv
                    .get_item(index + 1)?
                    .call_method1("startswith", ("-",))?
                    .is_truthy()?
            {
                return Ok(false);
            }
            if arg == "--format" {
                format = argv.get_item(index + 1)?.call_method0("lower")?.extract()?;
            }
        }
    }
    binary_stdout(cmd, &format)
}

#[pyfunction(signature=(console,cmd,args,result,*,as_json))]
fn _handoff_link(
    console: &Obj<'_>,
    cmd: &Obj<'_>,
    args: &Obj<'_>,
    result: &Obj<'_>,
    as_json: bool,
) -> PyResult<i32> {
    let py = console.py();
    let key = cmd.getattr("link")?;
    let url = if key.is_truthy()? && result.is_instance_of::<PyDict>() {
        result.call_method1("get", (&key,))?
    } else {
        py.None().into_bound(py)
    };
    if !url.is_instance_of::<PyString>() || !url.is_truthy()? {
        let label = if key.is_truthy()? {
            text(&key)?
        } else {
            "continuation".into()
        };
        return Err(cloud_error(
            py,
            &format!("the platform response did not include the expected {label} URL."),
        )?);
    }
    let origin = http(py)?.call_method0("app_url")?;
    if !py
        .import("strix.interface.url_safety")?
        .call_method(
            "is_safe_web_url",
            (&url,),
            Some(&kw!(py,"trusted_origin"=>origin)),
        )?
        .is_truthy()?
    {
        return Err(cloud_error(
            py,
            "the platform returned an invalid continuation URL.",
        )?);
    }
    if as_json {
        emit(console, result, true)?;
    } else {
        let interactive =
            tty(py, "stdin")? && tty(py, "stdout")? && !attr(args, "no_browser")?.is_truthy()?;
        say(console, "Open this URL to continue:")?;
        console.call_method(
            "print",
            (format!("  {}", clean(&url)?),),
            Some(&kw!(py,"markup"=>false,"soft_wrap"=>true)),
        )?;
        if interactive {
            py.import("webbrowser")?.call_method1("open", (url,))?;
        }
    }
    Ok(0)
}

fn write_error(py: Python<'_>, prefix: &str, e: PyErr) -> PyResult<PyErr> {
    if e.is_instance_of::<PyOSError>(py)
        || e.is_instance_of::<PyUnicodeDecodeError>(py)
        || e.is_instance(py, &py.import("requests")?.getattr("RequestException")?)
    {
        let err = cloud_error(py, &format!("{prefix}: {}", e.value(py)))?;
        return Ok(caused(py, err, e));
    }
    Ok(e)
}

// Use the Python stream protocol so stdout capture and requests' lazy
// decompression behave identically for file and pipe destinations.
fn chunks(response: &Obj<'_>, stream: &Obj<'_>, decode: bool) -> PyResult<u64> {
    let py = response.py();
    let iter = attr(response, "iter_content")?;
    let values = if iter.is_callable() {
        iter.call((), Some(&kw!(py,"chunk_size"=>1024*1024)))?
    } else {
        PyList::new(py, [attr(response, "content")?])?.into_any()
    };
    let bytes = py.import("builtins")?.getattr("bytes")?;
    let mut total = 0;
    for item in values.try_iter()? {
        let item = item?;
        if !item.is_truthy()? {
            continue;
        }
        let chunk = bytes.call1((item,))?;
        total += chunk.len()? as u64;
        let data = if decode {
            chunk.call_method1("decode", ("utf-8",))?
        } else {
            chunk
        };
        stream.call_method1("write", (data,))?;
    }
    Ok(total)
}

fn save(response: &Obj<'_>, path: &Obj<'_>, force: bool) -> PyResult<u64> {
    let py = response.py();
    let refusal = || {
        cloud_error(
            py,
            &format!("refusing to replace existing file {path}; pass --force to overwrite it."),
        )
    };
    if !force && path.call_method0("exists")?.is_truthy()? {
        return Err(refusal()?);
    }
    let parent = path.getattr("parent")?;
    let prefix = format!(".{}.", path.getattr("name")?);
    let open = || -> PyResult<Obj<'_>> {
        parent.call_method("mkdir", (), Some(&kw!(py,"parents"=>true,"exist_ok"=>true)))?;
        let options =
            kw!(py,"mode"=>"wb","prefix"=>prefix,"suffix"=>".tmp","dir"=>parent,"delete"=>false);
        py.import("tempfile")?
            .call_method("NamedTemporaryFile", (), Some(&options))
    };
    let stream = match open() {
        Ok(s) => s,
        Err(e) => return Err(write_error(py, &format!("could not write {path}"), e)?),
    };
    let temp = py
        .import("pathlib")?
        .call_method1("Path", (stream.getattr("name")?,))?;
    let written = chunks(response, &stream, false);
    let close = stream.call_method0("close");
    let publish = || -> PyResult<u64> {
        close?;
        let count = written?;
        if force {
            temp.call_method1("replace", (path,))?;
        } else {
            py.import("os")?.call_method1("link", (&temp, path))?;
        }
        Ok(count)
    };
    let result = publish();
    temp.call_method("unlink", (), Some(&kw!(py,"missing_ok"=>true)))?;
    match result {
        Err(e) if e.is_instance_of::<PyFileExistsError>(py) => Err(caused(py, refusal()?, e)),
        Err(e) => Err(write_error(py, &format!("could not write {path}"), e)?),
        ok => ok,
    }
}

#[pyfunction(signature=(console,response,path,*,force,as_json))]
fn _write_binary_file(
    console: &Obj<'_>,
    response: &Obj<'_>,
    path: &Obj<'_>,
    force: bool,
    as_json: bool,
) -> PyResult<i32> {
    let py = console.py();
    let size = save(response, path, force)?;
    if as_json {
        let payload = kw!(py,"output"=>path.str()?,"bytes"=>size);
        let headers = attr(response, "headers")?;
        if !headers.is_none() {
            let kind = headers.call_method1("get", ("content-type", ""))?.str()?;
            if !kind.is_empty()? {
                payload.set_item("content_type", kind)?;
            }
        }
        let opts = kw!(py,"as_json"=>true,"view"=>"binary_download");
        py.import("strix.interface.cloud.render")?.call_method(
            "emit",
            (console, payload),
            Some(&opts),
        )?;
    } else {
        say(console, "Saved to:")?;
        console.call_method(
            "print",
            (clean(path)?,),
            Some(&kw!(py,"markup"=>false,"soft_wrap"=>true)),
        )?;
    }
    Ok(0)
}

#[pyfunction(signature=(console,response,output,*,force=false,json_metadata=false))]
fn _emit_binary(
    console: &Obj<'_>,
    response: &Obj<'_>,
    output: Option<Obj<'_>>,
    force: bool,
    json_metadata: bool,
) -> PyResult<i32> {
    let py = console.py();
    let write = || -> PyResult<i32> {
        if !(200..300).contains(&response.getattr("status_code")?.extract::<i32>()?) {
            http(py)?.call_method1("check", (response,))?;
        }
        if let Some(output) = output {
            if output.is_truthy()? {
                let path = py
                    .import("pathlib")?
                    .call_method1("Path", (output,))?
                    .call_method0("expanduser")?;
                return _write_binary_file(console, response, &path, force, json_metadata);
            }
        }
        if tty(py, "stdout")? {
            return Err(usage(py,"binary responses require --output FILE when stdout is a terminal; redirect stdout only when intentionally piping the bytes.")?);
        }
        let stdout = py.import("sys")?.getattr("stdout")?;
        let buffer = attr(&stdout, "buffer")?;
        let result = if buffer.is_none() {
            chunks(response, &stdout, true)
        } else {
            chunks(response, &buffer, false)
        };
        if let Err(e) = result {
            return Err(write_error(
                py,
                "could not write the response to stdout",
                e,
            )?);
        }
        Ok(0)
    };
    let result = write();
    let close = attr(response, "close")?;
    if close.is_callable() {
        if let Err(e) = close.call0() {
            if !e.is_instance_of::<PyException>(py) {
                return Err(e);
            }
        }
    }
    result
}

/// Decide where a download may write before any request is sent. The same
/// immutable decision controls streaming, overwrites and output metadata.
#[pyclass(frozen, module = "strix.interface.cloud_policy")]
struct Download {
    path: Option<Py<PyAny>>,
    force: bool,
    metadata: bool,
}

#[pymethods]
impl Download {
    fn emit(&self, console: &Obj<'_>, response: &Obj<'_>) -> PyResult<i32> {
        let path = self.path.as_ref().map(|p| p.bind(console.py()).clone());
        _emit_binary(console, response, path, self.force, self.metadata)
    }
}

#[pyfunction]
fn download_options(cmd: &Obj<'_>, args: &Obj<'_>, query: &Obj<'_>) -> PyResult<Option<Download>> {
    let py = cmd.py();
    let audit_export = _audit_export_format(cmd, query)?.is_some();
    let path = attr(args, "output")?;
    let file = path.is_truthy()?;
    let json = attr(args, "json")?.is_truthy()?;
    let binary = cmd.getattr("binary")?.is_truthy()? || audit_export;
    if binary && json && !file {
        return Err(usage(
            py,
            concat!(
                "--json for a binary response requires --output FILE; omit --json only when ",
                "intentionally redirecting the raw bytes."
            ),
        )?);
    }
    if cmd.getattr("path")?.eq("/audit")? && file && !audit_export {
        return Err(usage(
            py,
            "--output requires --format csv, ndjson, jsonl, snowflake, or splunk.",
        )?);
    }
    if !binary {
        return Ok(None);
    }
    Ok(Some(Download {
        path: file.then(|| path.unbind()),
        force: attr(args, "force")?.is_truthy()?,
        metadata: json || (file && !tty(py, "stdout")?),
    }))
}

#[pyfunction(signature=(console,cmd,args,result,*,as_json))]
fn present_result(
    console: &Obj<'_>,
    cmd: &Obj<'_>,
    args: &Obj<'_>,
    result: &Obj<'_>,
    as_json: bool,
) -> PyResult<i32> {
    if cmd.getattr("link")?.is_truthy()? {
        _handoff_link(console, cmd, args, result, as_json)
    } else {
        super::cloud_errors::render_result(console, cmd, args, result, as_json)
    }
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_class::<Download>()?;
    export!(
        m,
        _load_data,
        _merge_extra_body,
        _positive_seconds,
        _audit_export_format,
        _one_time_secret_warning,
        _uses_raw_binary_stdout,
        download_options,
        present_result,
        _argv_uses_raw_binary_stdout,
        _handoff_link,
        _write_binary_file,
        _emit_binary
    )
}

#[pyfunction]
fn _load_data<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = value.py();
    let raw = if value.eq("-")? {
        py.import("sys")?.getattr("stdin")?.call_method0("read")?
    } else if value.call_method1("startswith", ("@",))?.is_truthy()? {
        let name = value.call_method1("removeprefix", ("@",))?;
        let path = py
            .import("pathlib")?
            .call_method1("Path", (name,))?
            .call_method0("expanduser")?;
        match path.call_method("read_text", (), Some(&kw!(py,"encoding"=>"utf-8"))) {
            Err(e) if e.is_instance_of::<PyOSError>(py) => {
                let error = cloud_error(py, &format!("could not read {path}: {}", e.value(py)))?;
                return Err(caused(py, error, e));
            }
            other => other?,
        }
    } else {
        value.clone()
    };
    const INVALID: &str = "--data must be a JSON object.";
    match py.import("json")?.call_method1("loads", (raw,)) {
        Err(e) if e.is_instance_of::<PyValueError>(py) => Err(caused(py, usage(py, INVALID)?, e)),
        Ok(data) if !data.is_instance_of::<PyDict>() => Err(usage(py, INVALID)?),
        result => result,
    }
}

#[pyfunction]
fn _merge_extra_body(body: &Map<'_>, extra_body: &Map<'_>) -> PyResult<()> {
    let mut duplicates = Vec::new();
    for key in extra_body.keys() {
        if body.contains(&key)? {
            duplicates.push(key.extract::<String>()?);
        }
    }
    if !duplicates.is_empty() {
        duplicates.sort();
        let flags = duplicates
            .iter()
            .map(|key| format!("--{}", key.replace('_', "-")))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(usage(
            body.py(),
            &format!("--data cannot override explicit option(s): {flags}"),
        )?);
    }
    body.call_method1("update", (extra_body,))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credential_notices_have_a_bounded_search_depth() -> PyResult<()> {
        Python::attach(|py| {
            let secret = kw!(py,"token"=>"fixture");
            let nested = kw!(py,"item"=>&secret);
            let twice = kw!(py,"result"=>&nested);
            let deep = kw!(py,"data"=>&twice);
            assert!(contains_secret(&twice, &["token"], 0)?);
            assert!(!contains_secret(&deep, &["token"], 0)?);
            secret.set_item("token", "")?;
            assert!(!contains_secret(&nested, &["token"], 0)?);
            Ok(())
        })
    }
    #[test]
    fn response_chunks_are_streamed_without_empty_writes() -> PyResult<()> {
        Python::attach(|py| {
            let mock = py.import("unittest.mock")?.call_method0("Mock")?;
            let parts = PyList::new(
                py,
                [
                    PyBytes::new(py, b"\0abc"),
                    PyBytes::new(py, b""),
                    PyBytes::new(py, b"\xff"),
                ],
            )?;
            mock.getattr("iter_content")?
                .setattr("return_value", parts)?;
            let output = py.import("io")?.call_method0("BytesIO")?;
            assert_eq!(chunks(&mock, &output, false)?, 5);
            assert_eq!(
                output
                    .call_method0("getvalue")?
                    .cast::<PyBytes>()?
                    .as_bytes(),
                b"\0abc\xff"
            );
            Ok(())
        })
    }
}
