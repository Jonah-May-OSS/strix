//! Bounded file context for a human approval. The submitted command is
//! never executed. Paths use the SDK validator, and readers use argv only.
#[path = "../../../await_sdk.rs"]
mod await_sdk;
use await_sdk::wait;
use pyo3::{
    prelude::*,
    types::{PyDict, PyString},
};

type Object = Py<PyAny>;
type Row = Py<PyDict>;
const MODULE: &str = "strix.core.action_approval_files";
const FILE_BYTES: usize = 64 * 1024;
const TOTAL_BYTES: usize = 128 * 1024;

async fn size(session: &Object, path: &str) -> PyResult<Option<u64>> {
    let op = Python::attach(|py| {
        let opts = PyDict::new(py);
        opts.set_item("shell", false)?;
        session
            .bind(py)
            .call_method("exec", ("stat", "-L", "-c", "%s", "--", path), Some(&opts))
            .map(Bound::unbind)
    })?;
    let response = wait(op).await?;
    Python::attach(|py| {
        let result = response.bind(py);
        if !result.call_method0("ok")?.is_truthy()? {
            return Ok(None);
        }
        let value = result
            .getattr("stdout")?
            .call_method0("decode")?
            .call_method0("strip")?;
        py.import("builtins")?
            .call_method1("int", (value,))?
            .extract::<u64>()
            .map(Some)
    })
}

async fn prefix(session: &Object, path: &str, limit: usize) -> PyResult<Option<Object>> {
    let validate = Python::attach(|py| {
        let file = py.import("pathlib")?.call_method1("Path", (path,))?;
        session.call_method1(py, "_validate_path_access", (file,))
    })?;
    let checked = wait(validate).await?;
    let op = Python::attach(|py| {
        let target = py
            .import("agents.sandbox.workspace_paths")?
            .call_method1("sandbox_path_str", (checked,))?;
        let target = if target.eq("-")? {
            PyString::new(py, "./-").into_any()
        } else {
            target
        };
        let opts = PyDict::new(py);
        opts.set_item("shell", false)?;
        opts.set_item("timeout", 10)?;
        session
            .bind(py)
            .call_method(
                "exec",
                ("head", "-c", limit.to_string(), "--", target),
                Some(&opts),
            )
            .map(Bound::unbind)
    })?;
    let result = wait(op).await?;
    Python::attach(|py| {
        if !result.bind(py).call_method0("ok")?.is_truthy()? {
            return Ok(None);
        }
        result.getattr(py, "stdout").map(Some)
    })
}

async fn read_file(review: &Object, session: &Object, path: &str) -> PyResult<Option<Object>> {
    let Some(observed) = size(session, path).await? else {
        return Ok(None);
    };
    let limit = Python::attach(|py| {
        review
            .bind(py)
            .call_method1("read_limit", (path, observed))?
            .extract::<usize>()
    })?;
    if limit == 0 {
        return Ok(None);
    }
    prefix(session, path, limit).await
}

#[pyfunction]
async fn command_files(session: Object, args: Row) -> PyResult<(Row, Row)> {
    let plan = Python::attach(|py| -> PyResult<_> {
        let args = args.bind(py);
        let Some(command) = args
            .get_item("cmd")?
            .filter(|s| s.is_instance_of::<PyString>())
        else {
            return Ok(None);
        };
        if session.is_none(py) {
            return Ok(None);
        }
        let mut dir = args.call_method1("get", ("workdir",))?;
        if !dir.is_truthy()? {
            dir = PyString::new(py, ".").into_any();
        }
        if !dir.is_instance_of::<PyString>() {
            return Ok(None);
        }
        let m = py.import(MODULE)?;
        let paths = m
            .call_method1("script_paths", (command, dir))?
            .extract::<Vec<String>>()?;
        let review = m.call_method1(
            "ReviewFiles",
            (
                m.getattr("_MAX_FILE_BYTES")?,
                m.getattr("_MAX_TOTAL_FILE_BYTES")?,
            ),
        )?;
        Ok(Some((paths, review.unbind())))
    })?;
    let Some((paths, review)) = plan else {
        return Ok(Python::attach(|py| {
            (PyDict::new(py).unbind(), PyDict::new(py).unbind())
        }));
    };
    for path in paths {
        match read_file(&review, &session, &path).await {
            Ok(Some(data)) => {
                Python::attach(|py| review.call_method1(py, "add", (path, data)))?;
            }
            Ok(None) => {}
            Err(err) => Python::attach(|py| -> PyResult<()> {
                if !err.is_instance_of::<pyo3::exceptions::PyException>(py) {
                    return Err(err);
                }
                let opts = PyDict::new(py);
                opts.set_item("exc_info", err.value(py))?;
                py.import(MODULE)?.getattr("logger")?.call_method(
                    "debug",
                    ("Could not read an approval script",),
                    Some(&opts),
                )?;
                Ok(())
            })?,
        }
    }
    Python::attach(|py| {
        let review = review.bind(py);
        let truncated = review.getattr("truncated")?;
        py.import(MODULE)?.getattr("logger")?.call_method1(
            "debug",
            (
                "Action approval file reads: bytes=%d, files_truncated=%d",
                review.getattr("bytes_read")?,
                truncated.len()?,
            ),
        )?;
        Ok((
            review.getattr("files")?.cast_into::<PyDict>()?.unbind(),
            truncated.cast_into::<PyDict>()?.unbind(),
        ))
    })
}

#[pymodule(gil_used = true)]
fn action_approval_files(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let storage = py.import("strix.storage")?;
    m.add("script_paths", storage.getattr("script_paths")?)?;
    m.add("ReviewFiles", storage.getattr("ReviewFiles")?)?;
    m.add("_MAX_FILE_BYTES", FILE_BYTES)?;
    m.add("_MAX_TOTAL_FILE_BYTES", TOTAL_BYTES)?;
    m.add(
        "logger",
        py.import("logging")?.call_method1("getLogger", (MODULE,))?,
    )?;
    m.add_function(wrap_pyfunction!(command_files, m)?)?;
    m.add("__all__", vec!["command_files", "script_paths"])
}
