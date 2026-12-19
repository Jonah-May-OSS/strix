use super::*;

#[test]
fn context_discloses_quantity_and_purpose() -> PyResult<()> {
    Python::attach(|py| {
        let body = kw!(py,"credits"=>5);
        let text = _payment_context(&body)?;
        assert!(text.len() >= 100 && text.contains("5 scan credit(s)"));
        Ok(())
    })
}

#[test]
fn wallet_environment_flags() -> PyResult<()> {
    Python::attach(|py| {
        let patch = py
            .import("unittest.mock")?
            .getattr("patch")?
            .call_method1("dict", ("os.environ", PyDict::new(py), true))?;
        patch.call_method0("start")?;
        let env = py.import("os")?.getattr("environ")?;
        assert!(!_mppx_wallet_configured(py)?);
        for key in ["MPPX_ACCOUNT", "MPPX_STRIPE_SECRET_KEY"] {
            env.set_item(key, "configured")?;
            assert!(_mppx_wallet_configured(py)?);
            env.del_item(key)?;
        }
        patch.call_method0("stop")?;
        Ok(())
    })
}

#[test]
fn worker_failure_does_not_expose_unfiltered_text() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "test_wallet")?;
        let mock = py.import("unittest.mock")?.call_method0("Mock")?;
        mock.setattr("side_effect", py.get_type::<PyOSError>())?;
        m.add("local_policy", mock)?;
        assert!(!_wallet_detail(&m, "Bearer sensitive")?.contains("sensitive"));
        assert!(_spend_status(&m, &PyString::new(py, "approved"))?.is_empty()?);
        let responses = PyList::empty(py);
        assert!(receipt(&m, &responses)?.is_none());
        Ok(())
    })
}

#[test]
fn wallet_connection_handles_status_and_launch_failures() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "test_wallet")?;
        billing(&m)?;
        let mock = py.import("unittest.mock")?.call_method0("Mock")?;
        m.setattr("_run_link_cli", &mock)?;
        for (body, connected) in [(r#"[{"authenticated":true}]"#, true), ("not json", false)] {
            mock.getattr("return_value")?.setattr("stdout", body)?;
            assert_eq!(_link_wallet_authenticated(&m, "mock")?, connected);
        }
        mock.setattr("side_effect", py.get_type::<PyOSError>())?;
        assert!(!_link_wallet_authenticated(&m, "mock")?);
        Ok(())
    })
}

#[test]
fn noninteractive_wallet_setup_never_launches_login() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "test_wallet")?;
        let connected = py.import("unittest.mock")?.call_method0("Mock")?;
        m.add("_link_wallet_authenticated", &connected)?;
        let c = console(py)?;
        connected.setattr("return_value", true)?;
        assert!(_prepare_link_wallet(&m, &c, "mock", true)?.is_none());
        connected.setattr("return_value", false)?;
        assert!(_prepare_link_wallet(&m, &c, "mock", true)?
            .unwrap()
            .contains("https://link.com/agents"));
        Ok(())
    })
}

#[test]
fn retries_only_on_an_approved_poll() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "test_wallet")?;
        billing(&m)?;
        let c = console(py)?;
        let empty = PyDict::new(py);
        for status in ["declined", "approved"] {
            let run = py.import("unittest.mock")?.call_method0("Mock")?;
            let replies = PyList::empty(py);
            let polled = format!(r#"{{"data":{{"status":"{status}"}}}}"#);
            for out in [
                r#"banner [{"id":"lsrq_1","status":"pending_approval","approval_url":"https://example.invalid"}]"#,
                &polled,
                "{}",
            ] {
                replies.append(
                    py.import("subprocess")?
                        .call_method1("CompletedProcess", (vec!["mock"], 0, out, ""))?,
                )?;
            }
            run.setattr("side_effect", replies)?;
            m.setattr("_run_wallet_command", &run)?;
            _run_link_wallet_flow(
                &m,
                &c,
                vec!["mock".into()],
                "https://example.invalid",
                &empty,
                "{}",
                &empty,
                &empty,
                true,
            )?;
            let approved = status == "approved";
            assert!(run
                .getattr("call_count")?
                .eq(if approved { 3 } else { 2 })?);
            let command = run.getattr("call_args")?.getattr("args")?.get_item(0)?;
            assert_eq!(command.contains("--spend-request-id")?, approved);
        }
        Ok(())
    })
}
