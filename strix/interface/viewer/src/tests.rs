use super::*;

#[test]
fn startup_respects_opt_out_and_sends_no_events() -> PyResult<()> {
    Python::attach(|py| {
        let mock = py.import("unittest.mock")?;
        let patch = mock.getattr("patch")?;
        let events = patch.call1(("strix.telemetry.events.run_native",))?;
        let sender = events.call_method0("start")?;
        let load = patch.call1(("strix.config.load_settings",))?;
        load.call_method0("start")?
            .getattr("return_value")?
            .getattr("telemetry")?
            .setattr("enabled", true)?;
        let io = py.import("io")?;
        let env = PyDict::new(py);
        env.set_item("STRIX_REQUIRE_PQC", "1")?;
        for name in [
            "HTTPS_PROXY",
            "ALL_PROXY",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
        ] {
            env.set_item(name, "")?;
            env.set_item(name.to_ascii_lowercase(), "")?;
        }
        for flag in ["1", "0", " No ", "OFF", "false"] {
            env.set_item("STRIX_TELEMETRY", flag)?;
            let context = patch.call_method1("dict", ("os.environ", &env))?;
            context.call_method0("start")?;
            let child = mock.call_method0("Mock")?;
            let input = io.call_method0("BytesIO")?;
            child.setattr("stdin", &input)?;
            let plan = PyBytes::new(py, b"{\"message\":\"\",\"open_browser\":false}\n");
            child.setattr("stdout", io.call_method1("BytesIO", (plan,))?)?;
            child.getattr("wait")?.setattr("return_value", 0)?;
            let code = _host(py, &child, &PyList::empty(py));
            context.call_method0("stop")?;
            assert_eq!(code?, 0);
            let request = py
                .import("json")?
                .call_method1("loads", (input.call_method0("getvalue")?,))?;
            assert!(request.get_item("pqc")?.eq("1")?);
            let analytics = request.get_item("analytics")?;
            if flag == "1" {
                assert_eq!(analytics.len()?, 4);
                for key in ["enabled", "strict", "session", "properties"] {
                    assert!(analytics.contains(key)?)
                }
                assert!(analytics.get_item("strict")?.is_truthy()?);
                let props = analytics.get_item("properties")?;
                assert_eq!(props.len()?, 4);
                for key in ["os", "arch", "python", "strix_version"] {
                    assert!(props.contains(key)?)
                }
            } else {
                assert!(analytics.is_none())
            }
        }
        sender.call_method0("assert_not_called")?;
        load.call_method0("stop")?;
        events.call_method0("stop")?;
        Ok(())
    })
}

#[test]
fn reaps_stalled_child() -> PyResult<()> {
    Python::attach(|py| {
        let sub = py.import("subprocess")?;
        let child = py.import("unittest.mock")?.call_method0("Mock")?;
        child.getattr("wait")?.setattr(
            "side_effect",
            sub.call_method1("TimeoutExpired", ("worker", 3))?,
        )?;
        cleanup(&child, &sub)?;
        child
            .getattr("stdin")?
            .getattr("close")?
            .call_method0("assert_called_once")?;
        child.getattr("kill")?.call_method0("assert_called_once")?;
        Ok(())
    })
}
