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

#[test]
fn option_names_handle_camel_case() {
    assert_eq!(display::_dest("scanId"), "scan_id");
    assert_eq!(display::_dest("chatId"), "chat_id");
    assert_eq!(display::_metavar("findingId"), "FINDING_ID");
    assert_eq!(display::_metavar("v2URL"), "V2_URL");
}

#[test]
fn rich_output_and_terminal_sink_use_utf8() -> PyResult<()> {
    Python::attach(|py| {
        let sys = py.import("sys")?;
        let io = py.import("io")?;
        let rich = py.import("rich.console")?.getattr("Console")?;
        let sample = "Reflected XSS in / ✓ → 🔍 · done";
        let streams = ["stdout", "stderr"].map(|name| -> PyResult<_> {
            let previous = sys.getattr(name)?;
            let raw = io.call_method0("BytesIO")?;
            let stream = io.call_method1("TextIOWrapper", (&raw, "cp1252"))?;
            Ok((name, previous, raw, stream))
        });
        let [a, b] = streams;
        let streams = [a?, b?];
        let result = (|| -> PyResult<()> {
            for (name, _, _, stream) in &streams {
                sys.setattr(*name, stream)?;
            }
            let error = rich.call0()?.call_method1("print", (sample,)).unwrap_err();
            assert!(error.is_instance_of::<pyo3::exceptions::PyUnicodeEncodeError>(py));
            force_utf8_streams(py)?;
            for (name, _, raw, stream) in &streams {
                assert!(stream.getattr("encoding")?.eq("utf-8")?);
                let args = PyDict::new(py);
                args.set_item("stderr", *name == "stderr")?;
                rich.call((), Some(&args))?
                    .call_method1("print", (sample,))?;
                stream.call_method0("flush")?;
                let output: String = raw
                    .call_method0("getvalue")?
                    .call_method0("decode")?
                    .extract()?;
                assert!(output.contains(sample));
            }
            Ok(())
        })();
        for (name, previous, _, _) in streams {
            sys.setattr(name, previous)?;
        }
        result?;
        let sink = display::_open_output_sink(py)?;
        assert!(sink.getattr("encoding")?.eq("utf-8")?);
        sink.call_method1("write", (format!("{sample}\n"),))?;
        sink.call_method0("close")?;
        Ok(())
    })
}
