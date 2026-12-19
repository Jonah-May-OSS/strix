use super::*;

#[test]
fn provider_aliases_and_routing() -> PyResult<()> {
    Python::attach(|py| {
        let m = py.import("strix.interface.auth_cli")?;
        assert_eq!(
            m.getattr("__all__")?.extract::<Vec<String>>()?,
            ["run_auth"]
        );
        assert!(m.getattr("LOGIN_PROVIDER")?.eq("chatgpt")?);
        for name in ["codex", "chatgpt"] {
            assert!(m.getattr("_ACCEPTED_PROVIDERS")?.contains(name)?);
        }
        for (verb, exit) in [("bogus", 2), ("model", 2), ("--help", 0)] {
            assert_eq!(run_auth(&m, vec![verb.into()])?, exit);
        }
        Ok(())
    })
}

#[test]
fn only_manual_input_can_omit_state() -> PyResult<()> {
    Python::attach(|py| {
        let m = codex(py)?;
        let patch = py
            .import("unittest.mock")?
            .getattr("patch")?
            .call_method1("object", (&m, "exchange_code"))?;
        let exchange = patch.call_method0("start")?;
        exchange.setattr("return_value", "ok")?;
        for (code, state, required, reason) in [
            (None, Some("expected"), true, "no_code"),
            (Some("code"), None, true, "state_mismatch"),
            (Some("code"), Some("wrong"), true, "state_mismatch"),
            (Some("code"), Some("wrong"), false, "state_mismatch"),
        ] {
            let e = _finish(py, code, state, "verifier", "expected", required).unwrap_err();
            assert!(e.is_instance(py, &m.getattr("CodexAuthError")?));
            assert!(e.value(py).getattr("code")?.eq(reason)?);
        }
        exchange.call_method0("assert_not_called")?;
        for (state, required) in [(None, false), (Some("expected"), true)] {
            assert!(_finish(py, Some("code"), state, "verifier", "expected", required)?.eq("ok")?);
        }
        patch.call_method0("stop")?;
        Ok(())
    })
}

#[test]
fn callback_only_accepts_the_configured_path_and_never_echoes_credentials() -> PyResult<()> {
    Python::attach(|py| {
        let m = py.import("strix.interface.auth_cli")?;
        let sdk = codex(py)?;
        let patch = py
            .import("unittest.mock")?
            .getattr("patch")?
            .call_method1("object", (&sdk, "CALLBACK_PORT", 0))?;
        patch.call_method0("start")?;
        let listener = listen(&m);
        patch.call_method0("stop")?;
        let server = listener?.expect("loopback listener");
        let port = server.server.getattr("server_port")?;
        let path = sdk.getattr("CALLBACK_PATH")?;
        for (url, status) in [
            ("/missing".to_string(), 404),
            (
                format!("{path}?code=test-only-code&state=test-only-state"),
                200,
            ),
        ] {
            let conn = py.import("http.client")?.call_method(
                "HTTPConnection",
                ("127.0.0.1", &port),
                Some(&kw!(py,"timeout"=>5)),
            )?;
            conn.call_method1("request", ("GET", url))?;
            let response = conn.call_method0("getresponse")?;
            assert!(response.getattr("status")?.eq(status)?);
            let content = response.call_method0("read")?.call_method0("decode")?;
            assert!(!content.contains("test-only")?);
            conn.call_method0("close")?;
        }
        assert!(server.event.call_method1("wait", (2,))?.is_truthy()?);
        let result = server.holder.as_any().get_item("result")?;
        assert!(result.get_item(0)?.eq("test-only-code")?);
        assert!(result.get_item(1)?.eq("test-only-state")?);
        Ok(())
    })
}

#[test]
fn login_aliases_and_unsupported_provider() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "test_auth")?;
        auth_cli(&m)?;
        let flow = py.import("unittest.mock")?.call_method0("Mock")?;
        m.setattr("_run_oauth_flow", &flow)?;
        let patch = py
            .import("unittest.mock")?
            .getattr("patch")?
            .call_method1("object", (codex(py)?, "save_record"))?;
        let save = patch.call_method0("start")?;
        assert_eq!(run_auth(&m, vec!["login".into(), "unsupported".into()])?, 2);
        flow.call_method0("assert_not_called")?;
        for name in ["chatgpt", "ChatGPT", "codex"] {
            assert_eq!(run_auth(&m, vec!["login".into(), name.into()])?, 0);
        }
        patch.call_method0("stop")?;
        assert!(flow.getattr("call_count")?.eq(3)?);
        assert!(save.getattr("call_count")?.eq(3)?);
        Ok(())
    })
}

#[test]
fn callback_page_has_no_login_data_and_falls_back_offline() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "test_auth")?;
        auth_cli(&m)?;
        assert!(_render_callback_html(&m)?.contains("data:image/png;base64,"));
        let mock = py.import("unittest.mock")?.call_method0("Mock")?;
        mock.setattr("side_effect", py.get_type::<PyOSError>())?;
        m.setattr("local_policy", &mock)?;
        assert!(_render_callback_html(&m)?.contains("Return to your terminal"));
        mock.call_method1("assert_called_once_with", ("callback_page",))?;
        Ok(())
    })
}

#[test]
fn status_is_literal_and_does_not_print_credentials() -> PyResult<()> {
    Python::attach(|py| {
        let m = py.import("strix.interface.auth_cli")?;
        let patch = py
            .import("unittest.mock")?
            .getattr("patch")?
            .call_method1("object", (codex(py)?, "read_record"))?;
        let read = patch.call_method0("start")?;
        read.setattr("return_value", py.None())?;
        assert_eq!(run_auth(&m, vec!["status".into()])?, 1);
        read.setattr(
            "return_value",
            kw!(py,"account_id"=>"[bold]test[/]\x1b[2J\u{202e}abc","access"=>"private"),
        )?;
        let file = py.import("io")?.call_method0("StringIO")?;
        let redirect = py
            .import("contextlib")?
            .call_method1("redirect_stdout", (&file,))?;
        redirect.call_method0("__enter__")?;
        let result = run_auth(&m, vec!["status".into()]);
        redirect.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
        patch.call_method0("stop")?;
        assert_eq!(result?, 0);
        let printed = file.call_method0("getvalue")?.extract::<String>()?;
        assert!(printed.contains(r"[bold]test[/]\x1b[2J\u202eabc"));
        assert!(!printed.contains("private"));
        Ok(())
    })
}
