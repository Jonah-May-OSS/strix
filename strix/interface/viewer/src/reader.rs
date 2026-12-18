//! Read-only saved-report protocol. Never forward arbitrary query parameters.
use super::*;
use pyo3::exceptions::PyFileNotFoundError;
use pyo3::types::PyString;

fn native(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.interface.viewer.native")
}

fn binary(py: Python<'_>) -> PyResult<Obj<'_>> {
    native(py)?.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))
}

fn require<'a>(binary: &Py<PyAny>, py: Python<'a>) -> PyResult<Obj<'a>> {
    if binary.is_none(py) {
        return Err(PyFileNotFoundError::new_err(
            "Install strix-report or configure STRIX_REPORT_BIN",
        ));
    }
    Ok(binary.bind(py).clone())
}

#[pyfunction]
fn _asset_frame<'a>(line: &[u8], stream: &Obj<'a>) -> PyResult<(String, Obj<'a>)> {
    let invalid = || PyValueError::new_err("Invalid asset frame");
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let split = line.iter().position(|&c| c == b'\t').ok_or_else(invalid)?;
    let digits = &line[split + 1..];
    if !digits.iter().all(u8::is_ascii_digit) || !line[..split].is_ascii() {
        return Err(invalid());
    }
    let size = std::str::from_utf8(digits)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| (1..=16 * 1024 * 1024).contains(n))
        .ok_or_else(invalid)?;
    let body = stream.call_method1("read", (size,))?;
    if body.len()? != size {
        return Err(PyOSError::new_err("Truncated asset frame"));
    }
    Ok((String::from_utf8_lossy(&line[..split]).into_owned(), body))
}

fn request<'a>(prefix: &str, data: &Obj<'a>) -> PyResult<Bound<'a, PyBytes>> {
    let py = data.py();
    let encoded = py.import("json")?.call_method1("dumps", (data,))?;
    Ok(PyBytes::new(py, format!("{prefix}{encoded}").as_bytes()))
}

fn decode<'a>(
    frame: &'a [u8],
    previous: Option<&str>,
    array: bool,
) -> Result<(&'a str, Option<&'a [u8]>), &'static str> {
    let frame = frame.strip_suffix(b"\n").unwrap_or(frame);
    if frame.len() < 19
        || frame[0] != b'"'
        || &frame[17..19] != b"\"\t"
        || !frame[1..17]
            .iter()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    {
        return Err("Invalid report validator");
    }
    let tag = std::str::from_utf8(&frame[..18]).map_err(|_| "Invalid report validator")?;
    let body = &frame[19..];
    if body.is_empty() && previous == Some(tag) {
        return Ok((tag, None));
    }
    let (start, end) = if array { (b'[', b']') } else { (b'{', b'}') };
    if body.first() != Some(&start) || body.last() != Some(&end) {
        return Err("Invalid report response");
    }
    Ok((tag, Some(body)))
}

type Snapshot<'a> = (String, Option<Bound<'a, PyBytes>>);

#[pyclass(module = "strix.interface.viewer.native", frozen)]
struct ReportReader {
    #[pyo3(get)]
    binary: Py<PyAny>,
    #[pyo3(get)]
    pipe: Py<PyAny>,
}

impl ReportReader {
    fn finish<'a>(
        &self,
        py: Python<'a>,
        frame: &Obj<'a>,
        previous: Option<&str>,
        array: bool,
    ) -> PyResult<Snapshot<'a>> {
        match decode(frame.cast::<PyBytes>()?.as_bytes(), previous, array) {
            Ok((tag, body)) => Ok((tag.to_owned(), body.map(|b| PyBytes::new(py, b)))),
            Err(reason) => {
                self.close(py)?;
                Err(PyValueError::new_err(reason))
            }
        }
    }
    fn exchange<'a>(&self, py: Python<'a>, data: Bound<'a, PyBytes>) -> PyResult<Obj<'a>> {
        self.pipe
            .bind(py)
            .call_method1("exchange", (require(&self.binary, py)?, data))
    }
}

#[pymethods]
impl ReportReader {
    #[new]
    fn new(py: Python<'_>) -> PyResult<Self> {
        Ok(Self {
            binary: binary(py)?.unbind(),
            pipe: native(py)?
                .call_method1("_ReportPipe", ("viewer-pages",))?
                .unbind(),
        })
    }

    fn close(&self, py: Python<'_>) -> PyResult<()> {
        self.pipe.bind(py).call_method0("close")?;
        Ok(())
    }

    fn asset<'a>(&self, py: Python<'a>, path: &Bound<'a, PyString>) -> PyResult<Obj<'a>> {
        let opts = PyDict::new(py);
        opts.set_item("asset", true)?;
        self.pipe.bind(py).call_method(
            "exchange",
            (require(&self.binary, py)?, request("asset\t", path)?),
            Some(&opts),
        )
    }

    #[pyo3(signature=(default,name))]
    fn directory<'a>(
        &self,
        py: Python<'a>,
        default: &Obj<'a>,
        name: Option<&str>,
    ) -> PyResult<Option<Obj<'a>>> {
        let Some(name) = name.filter(|s| !s.is_empty()) else {
            return Ok(Some(default.clone()));
        };
        if self.binary.is_none(py) {
            return Ok(None);
        }
        let args = PyList::empty(py);
        args.append(default.call_method0("absolute")?.getattr("parent")?.str()?)?;
        args.append(name)?;
        let req = request("directory\t", &args)?;
        let result = self
            .exchange(py, req)
            .and_then(|b| py.import("json")?.call_method1("loads", (b,)));
        match result {
            Ok(path) if path.is_instance_of::<PyString>() => {
                Ok(Some(py.import("pathlib")?.call_method1("Path", (path,))?))
            }
            Ok(_) => Ok(None),
            Err(e) if e.is_instance_of::<PyValueError>(py) || e.is_instance_of::<PyOSError>(py) => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    #[pyo3(signature=(root,path,query,previous))]
    fn document<'a>(
        &self,
        py: Python<'a>,
        root: &Obj<'a>,
        path: &str,
        query: &Bound<'a, PyDict>,
        previous: Option<&str>,
    ) -> PyResult<Snapshot<'a>> {
        let data = PyDict::new(py);
        data.set_item("root", root.call_method0("absolute")?.str()?)?;
        data.set_item("path", path)?;
        data.set_item("previous", previous)?;
        for key in ["page", "selected", "viewer"] {
            if let Some(values) = query.get_item(key)? {
                if values.is_truthy()? {
                    data.set_item(key, values.get_item(0)?)?;
                }
            }
        }
        let frame = self.exchange(py, request("browser\t", &data)?)?;
        let bytes = frame.cast::<PyBytes>()?.as_bytes();
        if matches!(bytes, b"error\t400\n" | b"error\t404\n") {
            let status = if bytes == b"error\t400\n" { 400 } else { 404 };
            return Err(PyErr::from_value(
                native(py)?.call_method1("DocumentError", (status,))?,
            ));
        }
        self.finish(py, &frame, previous, path == "/api/vulnerabilities")
    }

    #[pyo3(signature=(root,kind,previous))]
    fn snapshot<'a>(
        &self,
        py: Python<'a>,
        root: &Obj<'a>,
        kind: &str,
        previous: Option<&str>,
    ) -> PyResult<Snapshot<'a>> {
        require(&self.binary, py)?;
        let frame = if kind == "transcript" {
            py.import("strix.interface.tui.approval_history")?
                .call_method1("transcript_frame", (root, previous))?
        } else {
            let data = PyDict::new(py);
            data.set_item("root", root.call_method0("absolute")?.str()?)?;
            data.set_item("conditional", true)?;
            data.set_item("previous", previous)?;
            data.set_item("kind", kind)?;
            self.exchange(py, request("", &data)?)?
        };
        self.finish(py, &frame, previous, kind == "vulnerabilities")
    }

    fn running(&self, py: Python<'_>, root: &Obj<'_>) -> PyResult<bool> {
        match self.snapshot(py, root, "runtime", None) {
            Ok((_, body)) => Ok(body.is_some_and(|b| b.as_bytes() == br#"{"running":true}"#)),
            Err(e) if e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
}

#[pyfunction]
fn saved_data<'a>(py: Python<'a>, root: &Obj<'a>, kind: &str) -> PyResult<Obj<'a>> {
    let bin = binary(py)?.unbind();
    let args = PyList::empty(py);
    args.append(require(&bin, py)?.str()?)?;
    args.append("viewer-data")?;
    args.append(kind)?;
    args.append(root.call_method0("absolute")?.str()?)?;
    match native(py)?.call_method1("run_native", (args,)) {
        Err(e) if e.is_instance(py, &py.import("subprocess")?.getattr("SubprocessError")?) => {
            let err = PyValueError::new_err("Report unavailable");
            err.set_cause(py, Some(e));
            Err(err)
        }
        result => result,
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ReportReader>()?;
    m.add_function(wrap_pyfunction!(_asset_frame, m)?)?;
    m.add_function(wrap_pyfunction!(saved_data, m)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_conditional_frames() {
        let tag = r#""1234567890abcdef""#;
        for bad in [
            b"not-a-tag\t{}\n".as_slice(),
            b"\"1234567890abcdef\"\t\n",
            b"\"1234567890abcdef\"\t[]\n",
            b"\"1234567890ABCDEF\"\t{}\n",
        ] {
            assert!(decode(bad, None, false).is_err());
        }
        assert_eq!(
            decode(b"\"1234567890abcdef\"\t\n", Some(tag), true),
            Ok((tag, None))
        );
        assert_eq!(
            decode(b"\"1234567890abcdef\"\t[]\n", None, true),
            Ok((tag, Some(b"[]".as_slice())))
        );
    }
    #[test]
    fn invalid_frames_close_the_pipe() -> PyResult<()> {
        Python::attach(|py| {
            let pipe = py.import("unittest.mock")?.call_method0("Mock")?;
            let reader = ReportReader {
                binary: py.None(),
                pipe: pipe.clone().unbind(),
            };
            let frame = PyBytes::new(py, b"not-a-tag\t{}\n");
            let error = reader.finish(py, &frame, None, false).unwrap_err();
            assert!(error.is_instance_of::<PyValueError>(py));
            pipe.getattr("close")?.call_method0("assert_called_once")?;
            Ok(())
        })
    }

    #[test]
    fn asset_limits() -> PyResult<()> {
        Python::attach(|py| {
            let io = py.import("io")?;
            let stream = io.call_method1("BytesIO", (PyBytes::new(py, b"short"),))?;
            for bad in [
                b"bad\n".as_slice(),
                b"text/html\t0\n",
                b"text/css\t16777217\n",
                b"text/html\t+3\n",
            ] {
                assert!(_asset_frame(bad, &stream)
                    .unwrap_err()
                    .is_instance_of::<PyValueError>(py));
            }
            assert!(_asset_frame(b"image/png\t12\n", &stream)
                .unwrap_err()
                .is_instance_of::<PyOSError>(py));
            Ok(())
        })
    }
}
