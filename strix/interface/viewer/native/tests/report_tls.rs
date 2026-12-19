//! Validate relay input and failure handling without making a network call.
//! An isolated integration-test process owns the temporary module hooks.
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList},
};

#[test]
fn strict_relay_never_downgrades_or_replays() -> PyResult<()> {
    Python::attach(|py| {
        let native = py.import("strix.interface.viewer.native")?;
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let env = py.import("os")?.getattr("environ")?;
        let executable = py.import("sys")?.getattr("executable")?;
        env.set_item("STRIX_REPORT_BIN", &executable)?;
        let url = mock.call0()?;
        let send = mock.call0()?;
        let origin = "https://example.invalid";
        url.setattr("return_value", origin)?;
        send.setattr("return_value", PyBytes::new(py, br#"{"ok":true}"#))?;
        native.setattr("relay_url", &url)?;
        native.setattr("run_native", &send)?;
        let action = |kind: &str| -> PyResult<_> {
            let args = PyDict::new(py);
            args.set_item("email", "fixture@example.invalid")?;
            args.set_item("kind", kind)?;
            Ok(args)
        };
        let rejected = |args: &Bound<'_, PyDict>, code: &str| -> PyResult<()> {
            let err = native
                .call_method("viewer_relay", (), Some(args))
                .unwrap_err();
            assert!(err.is_instance(py, &native.getattr("RelayError")?));
            assert!(err.value(py).getattr("code")?.eq(code)?);
            Ok(())
        };
        let start = action("start")?;
        for mode in ["true", "", "2"] {
            env.set_item("STRIX_REQUIRE_PQC", mode)?;
            rejected(&start, "strict_tls_unavailable")?;
            send.call_method0("assert_not_called")?;
        }
        env.set_item("STRIX_REQUIRE_PQC", "1")?;
        let feedback = action("feedback")?;
        feedback.set_item("message", "sample")?;
        native.call_method("viewer_relay", (), Some(&feedback))?;
        send.call_method0("assert_called_once")?;
        let args = send.getattr("call_args")?.getattr("args")?;
        let binary = executable.extract::<String>()?;
        assert!(args
            .get_item(0)?
            .eq(PyList::new(py, [binary.as_str(), "viewer-relay"])?)?);
        let expected = PyDict::new(py);
        expected.set_item("strict", true)?;
        expected.set_item("app_url", origin)?;
        expected.set_item("action", feedback)?;
        assert!(py
            .import("json")?
            .call_method1("loads", (args.get_item(1)?,))?
            .eq(expected)?);
        url.setattr("return_value", "http://example.invalid")?;
        rejected(&start, "strict_tls_unavailable")?;
        send.call_method0("assert_called_once")?;
        url.setattr("return_value", origin)?;
        send.call_method0("reset_mock")?;
        send.setattr(
            "side_effect",
            py.import("subprocess")?
                .call_method1("TimeoutExpired", ("viewer-relay", 15))?,
        )?;
        rejected(&start, "unavailable")?;
        send.call_method0("assert_called_once")?;
        send.setattr("side_effect", py.None())?;
        let verify = action("verify")?;
        verify.set_item("code", "sample")?;
        for (body, code) in [
            (r#"{"error":"invalid_code"}"#, "invalid_code"),
            ("[]", "unavailable"),
            ("malformed", "unavailable"),
            ("{}", "unavailable"),
        ] {
            send.call_method0("reset_mock")?;
            send.setattr("return_value", PyBytes::new(py, body.as_bytes()))?;
            rejected(&verify, code)?;
            send.call_method0("assert_called_once")?;
        }
        Ok(())
    })
}
