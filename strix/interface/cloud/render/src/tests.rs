use super::*;

// Observe the actual worker boundary as well as the Rich output. The mock
// delegates to the installed policy implementation for every request.
fn check(f: impl FnOnce(Python<'_>, Obj<'_>) -> PyResult<()>) -> PyResult<()> {
    // All cases patch the same module attribute. Python releases the GIL
    // during worker I/O, so lock before attaching to the interpreter.
    static POLICY_PATCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = POLICY_PATCH.lock().unwrap_or_else(|e| e.into_inner());
    Python::attach(|py| {
        let render = py.import("strix.interface.cloud.render")?;
        let original = render.getattr("local_policy")?;
        let calls = py.import("unittest.mock")?.call_method(
            "Mock",
            (),
            Some(&kwargs!(py,"wraps"=>&original)),
        )?;
        render.setattr("local_policy", &calls)?;
        let result = f(py, calls);
        render.setattr("local_policy", original)?;
        result
    })
}

fn draw(py: Python<'_>, width: usize, cases: &[(&str, &str)]) -> PyResult<String> {
    let file = py.import("io")?.call_method0("StringIO")?;
    let console = py.import("rich.console")?.call_method(
        "Console",
        (),
        Some(&kwargs!(py,"file"=>&file,"width"=>width,"force_terminal"=>false)),
    )?;
    for &(view, json) in cases {
        let data = py.import("json")?.call_method1("loads", (json,))?;
        emit(
            py,
            &console,
            &data,
            false,
            false,
            None,
            None,
            Some(view),
            None,
        )?;
    }
    file.call_method0("getvalue")?.extract()
}

#[test]
fn narrow_and_wide_layouts_keep_values_local() -> PyResult<()> {
    check(|py, calls| {
        for width in [72, 160] {
            let out = draw(
                py,
                width,
                &[
                    (
                        "",
                        r#"{"id":"doc","command":"example private value","user_id":"hidden"}"#,
                    ),
                    (
                        "",
                        &format!(
                            r#"[{{"name":"private value","id":"long-{}"}}]"#,
                            "a".repeat(80)
                        ),
                    ),
                ],
            )?;
            assert!(
                out.contains("private value")
                    && out.contains("Copyable selectors")
                    && !out.contains("hidden")
            );
        }
        assert!(!calls
            .getattr("call_args_list")?
            .repr()?
            .contains("private value")?);
        Ok(())
    })
}

#[test]
fn machine_output_bypasses_policy() -> PyResult<()> {
    check(|py, calls| {
        let file = py.import("io")?.call_method0("StringIO")?;
        let redirect = py
            .import("contextlib")?
            .call_method1("redirect_stdout", (&file,))?;
        redirect.call_method0("__enter__")?;
        let result = emit(
            py,
            &file,
            kwargs!(py,"title"=>"sample").as_any(),
            true,
            false,
            None,
            None,
            None,
            None,
        );
        redirect.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
        result?;
        assert!(file.call_method0("getvalue")?.contains("sample")?);
        calls.call_method0("assert_not_called")?;
        Ok(())
    })
}

#[test]
fn nested_fields_use_one_preview_request() -> PyResult<()> {
    check(|py, calls| {
        let out = draw(
            py,
            160,
            &[(
                "",
                r#"{"rows":[{"title":"private prose","severity":"high"}],"object":{"firstValue":"private prose","nested":{}},"numbers":[0,1,2,3,4,5,6,7,8,9,10,11,12]}"#,
            )],
        )?;
        for value in [
            "high: private prose",
            "first value: private prose",
            "11, … 1 more",
        ] {
            assert!(out.contains(value));
        }
        let requests = calls
            .getattr("call_args_list")?
            .repr()?
            .extract::<String>()?;
        assert!(!requests.contains("private prose"));
        assert_eq!(requests.matches("'previews'").count(), 1);
        Ok(())
    })
}

#[test]
fn summary_preserves_row_identity() -> PyResult<()> {
    check(|py, calls| {
        let rows = PyList::new(py, [kwargs!(py,"id"=>"private record")])?;
        let page = kwargs!(py,"page"=>1,"total_pages"=>2,"token"=>"private metadata");
        let data =
            kwargs!(py,"data"=>kwargs!(py,"items"=>&rows,"meta"=>page),"note"=>"private note");
        let (plan, selected) = _presentation(&data, Some("GET /vulnerabilities"))?;
        assert!(selected.unwrap().is(&rows));
        assert!(plan.get_item("pagination")?.contains("--page 2")?);
        calls.call_method0("assert_called_once")?;
        assert!(!calls
            .getattr("call_args_list")?
            .repr()?
            .contains("private")?);
        rows.append("x")?;
        assert!(_presentation(&rows, None)?.1.is_none());
        Ok(())
    })
}

#[test]
fn analytics_and_accounts_send_only_shapes_and_flags() -> PyResult<()> {
    check(|py, calls| {
        let out = draw(
            py,
            160,
            &[
                (
                    "GET /analytics/overview",
                    r#"{"name":"private-name","labels":["private-first","private-next"],"tail":123456789012345678901234567890,"series":[{"data":"private-hidden"}]}"#,
                ),
                (
                    "GET /analytics/scan-frequency",
                    &format!(
                        r#"{{"items":[{{"count":false}},{{"total":-1}},{{"scan_count":1{},"date":"private-date"}}]}}"#,
                        "0".repeat(400)
                    ),
                ),
                (
                    "GET /domains/{domainId}/test-users",
                    r#"{"items":[{"id":"private-id","has_password":true,"password":"private-raw","mfa_method":"magic_link","mfa_email":"private-address"}],"auth_checks":[{"test_user_id":"private-id","status":"private-result"},{"test_user_id":"private-id","status":"private-older"}]}"#,
                ),
                (
                    "GET /chat/{chatId}/credentials",
                    r#"{"credentials":[{"username":"private-user","password":"private-raw","totp":"private-key"}]}"#,
                ),
            ],
        )?;
        for expected in [
            "private-name",
            "private-first, private-next",
            "123456789012345678901234567890",
            "private-address",
            "private-result",
            "private-user",
        ] {
            assert!(out.contains(expected));
        }
        for hidden in [
            "private-hidden",
            "private-raw",
            "private-key",
            "private-older",
        ] {
            assert!(!out.contains(hidden));
        }
        let requests = calls.getattr("call_args_list")?;
        assert!(!requests.repr()?.contains("private-")?);
        let mut found = false;
        for request in requests.try_iter()? {
            let request = request?;
            if request.getattr("args")?.get_item(0)?.eq("frequency")? {
                let kw = request.getattr("kwargs")?;
                assert_eq!(kw.len()?, 1);
                assert_eq!(
                    kw.get_item("active")?.extract::<Vec<bool>>()?,
                    [false, false, true]
                );
                found = true;
            }
        }
        assert!(found);
        Ok(())
    })
}

#[test]
fn report_projections_exclude_unrelated_values() -> PyResult<()> {
    check(|py, calls| {
        let out = draw(
            py,
            160,
            &[
                (
                    "GET /scans/{scanId}/trace",
                    r#"{"steps":[{"args":{"sensitive-key":"sensitive-body"},"event_id":"event"},{"result":"sensitive-output"},{"finding":{"title":"Public title","description":"sensitive-detail"}}]}"#,
                ),
                (
                    "GET /pr-reviews",
                    r#"{"items":[{"pr_title":"Review","findings":{"total":3,"evidence":"sensitive-proof"}}],"counts":{"open":2,"note":"sensitive-text"}}"#,
                ),
                (
                    "GET /chat/{chatId}",
                    r#"{"chat":{"sandbox_api_url":"sensitive-url"}}"#,
                ),
            ],
        )?;
        for value in [
            "arguments: 1 field(s)",
            "result: text (16 character(s))",
            "Public title",
            "Review",
            "sandbox attached",
        ] {
            assert!(out.contains(value));
        }
        assert!(!out.contains("sensitive-"));
        assert!(!calls
            .getattr("call_args_list")?
            .repr()?
            .contains("sensitive-")?);
        Ok(())
    })
}

#[test]
fn large_trace_payload_stays_local() -> PyResult<()> {
    check(|py, calls| {
        let size = 4 * 1024 * 1024;
        let body = format!("private-data{}", "x".repeat(size - 12));
        let trace = format!(r#"{{"steps":[{{"result":"{body}","event_id":"one"}}]}}"#);
        let out = draw(py, 160, &[("GET /scans/{scanId}/trace", &trace)])?;
        assert!(out.contains(&format!("result: text ({size} character(s))")));
        let mut bytes = 0;
        for request in calls.getattr("call_args_list")?.try_iter()? {
            let payload = py
                .import("json")?
                .call_method1("dumps", (request?.getattr("kwargs")?,))?
                .extract::<String>()?;
            assert!(!payload.contains("private-data"));
            bytes += payload.len();
        }
        assert!((1..4096).contains(&bytes));
        Ok(())
    })
}
