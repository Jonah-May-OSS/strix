use super::*;
use pyo3::types::PyString;
#[test]
fn links_fail_closed() {
    Python::attach(|py| {
        let local = PyString::new(py, "http://localhost:8000/report");
        assert!(!is_safe_web_url(&local, None, false));
        assert!(is_safe_web_url(&local, Some("http://localhost:8000"), true));
        assert!(!is_safe_web_url(
            &local,
            Some("http://localhost:8001"),
            true
        ));
        assert!(!is_safe_web_url(py.None().bind(py), None, false));
        assert!(!is_safe_web_url(
            &PyString::new(py, "https://public.example/\n"),
            None,
            false
        ));
    });
}

#[test]
fn unicode_streams() -> PyResult<()> {
    Python::attach(|py| {
        let io = py.import("io")?;
        let raw = io.call_method0("BytesIO")?;
        let stream = io.call_method1("TextIOWrapper", (&raw, "cp1252"))?;
        configure(&stream)?;
        let sample = "✓ → 🔍 · done";
        stream.call_method1("write", (sample,))?;
        stream.call_method0("flush")?;
        assert_eq!(
            raw.call_method0("getvalue")?.extract::<Vec<u8>>()?,
            sample.as_bytes()
        );
        configure(&io.call_method0("StringIO")?)?;
        configure(py.None().bind(py))?;
        stream.call_method0("close")?;
        configure(&stream)
    })
}

#[test]
fn namespace_and_completion_privacy() -> PyResult<()> {
    Python::attach(|py| {
        let patch = py.import("unittest.mock")?.getattr("patch")?;
        let binary = patch.call1(("strix.interface.viewer.native.executable",))?;
        binary
            .call_method0("start")?
            .setattr("return_value", "reporter")?;
        let process = patch.call1(("subprocess.run",))?;
        let mock = process.call_method0("start")?;
        mock.getattr("return_value")?.setattr("returncode", 7)?;
        let args = PyList::new(py, ["list", "example"])?;
        assert_eq!(run_report(py, &args)?, 7);
        let call = mock.getattr("call_args")?;
        assert_eq!(
            call.getattr("args")?
                .get_item(0)?
                .extract::<Vec<String>>()?,
            ["reporter", "public-report", "list", "example"]
        );
        assert_eq!(run_completions(py, &args)?, 7);
        let call = mock.getattr("call_args")?;
        assert_eq!(
            call.getattr("args")?
                .get_item(0)?
                .extract::<Vec<String>>()?,
            ["reporter", "shell-completions"]
        );
        assert_eq!(
            call.getattr("kwargs")?
                .get_item("input")?
                .extract::<Vec<u8>>()?,
            br#"["list", "example"]"#
        );
        for name in ["completion", "completions", "report", "ticket"] {
            let argv = PyList::new(py, ["strix", name, "example"])?;
            assert_eq!(run_offline(py, &argv)?, Some(7));
        }
        let call = mock.getattr("call_args")?;
        assert_eq!(
            call.getattr("args")?
                .get_item(0)?
                .extract::<Vec<String>>()?,
            ["reporter", "public-report", "ticket", "example"]
        );
        assert_eq!(run_offline(py, &PyList::new(py, ["strix"])?)?, None);
        assert_eq!(
            run_offline(py, &PyList::new(py, ["strix", "--help"])?)?,
            None
        );
        process.call_method0("stop")?;
        binary.call_method0("stop")?;
        Ok(())
    })
}
