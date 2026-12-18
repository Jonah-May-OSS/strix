//! Exercise the installed extension. Substitute the delivery boundary before
//! enabling events so no test can send anything to a telemetry service.
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList},
};
use serde_json::{json, Value};
use std::sync::Mutex;
type Obj<'p> = Bound<'p, PyAny>;

fn host(test: impl for<'a> FnOnce(Python<'a>, &Obj<'a>) -> PyResult<()>) {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    Python::attach(|py| {
        let package = py.import("strix.telemetry").unwrap();
        let path = package
            .getattr("__file__")
            .unwrap()
            .extract::<String>()
            .unwrap();
        assert!(path.ends_with(".pyd") || path.ends_with(".so"));
        if let Err(e) = test(py, &package) {
            e.print(py);
            panic!("telemetry test failed")
        }
    })
}

struct Patch<'p>(Obj<'p>, String, Obj<'p>);
impl Drop for Patch<'_> {
    fn drop(&mut self) {
        self.0.setattr(&self.1, &self.2).unwrap();
    }
}
fn patch<'p>(obj: &Obj<'p>, key: &str, replacement: &Obj<'p>) -> PyResult<Patch<'p>> {
    let guard = Patch(obj.clone(), key.to_owned(), obj.getattr(key)?);
    obj.setattr(key, replacement)?;
    Ok(guard)
}
fn returns<'p>(py: Python<'p>, value: impl IntoPyObject<'p>) -> PyResult<Obj<'p>> {
    let m = py.import("unittest.mock")?.call_method0("Mock")?;
    m.setattr("return_value", value)?;
    Ok(m)
}
fn data<'p>(py: Python<'p>, v: Value) -> PyResult<Obj<'p>> {
    py.import("json")?.call_method1("loads", (v.to_string(),))
}
fn capture(spy: &Obj<'_>) -> PyResult<Vec<Value>> {
    let mut rows = vec![];
    for call in spy.getattr("call_args_list")?.try_iter()? {
        let call = call?;
        let args = call.getattr("args")?;
        assert_eq!(
            args.get_item(0)?.extract::<Vec<String>>()?,
            ["fake", "analytics-submit"]
        );
        assert!(call.getattr("kwargs")?.get_item("timeout")?.eq(6)?);
        let bytes = args.get_item(1)?.extract::<Vec<u8>>()?;
        assert!(!String::from_utf8_lossy(&bytes).contains("private"));
        rows.push(serde_json::from_slice(&bytes).unwrap());
    }
    Ok(rows)
}

#[test]
fn opt_out_precedes_first_run_and_only_approved_fields_reach_the_worker() {
    host(|py, pkg| {
        let events = pkg.getattr("events")?;
        let delivery = returns(py, PyBytes::new(py, b"true\n"))?;
        let _send = patch(&events, "run_native", &delivery)?;
        let _binary = patch(&events, "executable", &returns(py, "fake")?)?;
        let marker = returns(py, true)?;
        let _marker = patch(&events, "is_first_run", &marker)?;
        let config = py.import("strix.config")?;
        let settings = py.import("unittest.mock")?.call_method0("Mock")?;
        let _settings = patch(&config, "load_settings", &returns(py, &settings)?)?;
        let env = py.import("os")?.getattr("environ")?;
        let opts = PyDict::new(py);
        opts.set_item("STRIX_TELEMETRY", "1")?;
        opts.set_item("STRIX_REQUIRE_PQC", "1")?;
        let mut keys = vec![];
        for key in [
            "HTTPS_PROXY",
            "ALL_PROXY",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
        ] {
            for k in [key.to_string(), key.to_lowercase()] {
                opts.set_item(&k, "")?;
                keys.push(k);
            }
        }
        let scope = py
            .import("unittest.mock")?
            .getattr("patch")?
            .call_method1("dict", (&env, opts))?;
        scope.call_method0("start")?;
        let post = pkg.getattr("posthog")?;
        let scarf = pkg.getattr("scarf")?;
        settings.getattr("telemetry")?.setattr("enabled", false)?;
        scarf.call_method1("error", ("startup",))?;
        settings.getattr("telemetry")?.setattr("enabled", true)?;
        for key in keys
            .iter()
            .map(String::as_str)
            .chain(["STRIX_TELEMETRY", "STRIX_REQUIRE_PQC"])
        {
            let old = env.get_item(key)?;
            env.set_item(key, "invalid")?;
            post.call_method1("start", (py.None(), py.None(), false, false, false))?;
            env.set_item(key, old)?;
        }
        marker.call_method0("assert_not_called")?;
        delivery.call_method0("assert_not_called")?;
        post.call_method1("start", ("vendor/model", "quick", true, false, false))?;
        pkg.call_method1("set_scan_phase", ("sandbox_init",))?;
        let err = py
            .import("builtins")?
            .call_method1("TimeoutError", ("private",))?;
        pkg.call_method1("report_error", ("failure", err))?;
        pkg.call_method1("report_error", ("missing",))?;
        post.call_method1(
            "viewer_interaction",
            (
                data(
                    py,
                    json!({"wire":"viewer_action","fields":{"view":["list"],"sort":["time"]}}),
                )?,
                data(py, json!({"view":" list ","sort":"private","id":"private"}))?,
            ),
        )?;
        post.call_method1("finding", ("high", "CWE-123", false))?;
        post.call_method1("viewer_opened", ("tui", true))?;
        post.call_method0("viewer_feedback_submitted")?;
        let rows = capture(&delivery)?;
        assert_eq!(rows.len(), 9);
        for row in &rows {
            assert_eq!(row["session"], rows[0]["session"]);
            assert_eq!(row["strict"], true);
            assert_eq!(row["enabled"], true);
        }
        assert_eq!(rows[0]["properties"]["first_run"], true);
        assert_eq!(rows[0]["properties"]["auth_mode"], "api_key");
        for (i, name) in ["posthog", "scarf"].iter().enumerate() {
            assert_eq!(rows[i + 1]["destination"], *name);
            assert_eq!(rows[i + 1]["properties"]["phase"], "sandbox_init");
            assert_eq!(
                rows[i + 1]["properties"]["exception_type"],
                json!(["builtins", "TimeoutError"])
            );
            assert!(rows[i + 3]["properties"].get("exception_type").is_none());
            assert!(rows[i + 3]["properties"].get("exception_cause").is_none());
        }
        assert_eq!(rows[5]["properties"]["view"], "list");
        assert_eq!(rows[6]["event"], "finding_reported");
        assert_eq!(rows[7]["properties"]["live"], true);
        assert_eq!(rows[8]["event"], "viewer_feedback_submitted");
        delivery.setattr("side_effect", py.get_type::<pyo3::exceptions::PyOSError>())?;
        assert!(!post
            .call_method1("_send", ("error", PyDict::new(py)))?
            .is_truthy()?);
        scope.call_method0("stop")?;
        Ok(())
    });
}

#[test]
fn class_names_honor_chaining_suppression_and_groups() {
    host(|py, pkg| {
        let common = pkg.getattr("_common")?;

        let builtins = py.import("builtins")?;
        let exc = builtins.call_method1("RuntimeError", ("private",))?;
        let cause = builtins.call_method1("KeyError", ("private",))?;
        exc.setattr("__context__", &cause)?;
        assert!(common
            .call_method1("exception_props", (&exc,))?
            .get_item("exception_cause")?
            .eq(("builtins", "KeyError"))?);
        exc.setattr("__cause__", py.None())?;
        assert_eq!(common.call_method1("exception_props", (&exc,))?.len()?, 1);
        exc.setattr("__cause__", builtins.call_method0("ConnectionError")?)?;
        let props = common.call_method1("exception_props", (&exc,))?;
        assert!(props
            .get_item("exception_type")?
            .eq(("builtins", "RuntimeError"))?);
        assert!(props
            .get_item("exception_cause")?
            .eq(("builtins", "ConnectionError"))?);
        let group = builtins.call_method1(
            "ExceptionGroup",
            ("private", PyList::new(py, [cause, exc])?),
        )?;
        assert!(common
            .call_method1("exception_props", (&group,))?
            .get_item("exception_type")?
            .eq(("builtins", "KeyError"))?);
        Ok(())
    })
}

#[test]
fn first_run_is_cached_across_destinations() {
    host(|py, pkg| {
        let dir = tempfile::tempdir()?;
        let path = py.import("pathlib")?.getattr("Path")?;
        let home = path.call1((dir.path(),))?;
        let common = pkg.getattr("_common")?;
        let _home = patch(&path, "home", &returns(py, home)?)?;
        let _cached = patch(&common, "_FIRST_RUN_CACHED", py.None().bind(py))?;
        for expected in [true, true, false] {
            if !expected {
                common.setattr("_FIRST_RUN_CACHED", py.None())?;
            }
            assert!(common.call_method0("is_first_run")?.eq(expected)?);
            assert!(dir.path().join(".strix/.seen").is_file());
        }
        Ok(())
    })
}

#[test]
fn shutdown_retries_and_only_counts_the_current_process() {
    host(|py, pkg| {
        let events = pkg.getattr("events")?;
        let _enabled = patch(&events, "_enabled", &returns(py, true)?)?;
        let _delivery = patch(
            &events,
            "run_native",
            &returns(py, PyBytes::new(py, b"true"))?,
        )?;
        py.import("litellm")?;
        let usage = py.import("agents.usage")?.getattr("Usage")?;
        let state = py.import("strix.report.state")?.getattr("ReportState")?;
        for name in ["posthog", "scarf"] {
            for resume in [false, true] {
                let dir = tempfile::tempdir()?;
                let new_state = || -> PyResult<_> {
                    let s = state.call1(("example",))?;
                    s.setattr(
                        "_run_dir",
                        py.import("pathlib")?.call_method1("Path", (dir.path(),))?,
                    )?;
                    Ok(s)
                };
                let record = |s: &Obj<'_>, count: u64, cost: f64| -> PyResult<()> {
                    let counts = PyDict::new(py);
                    for (k, v) in [
                        ("requests", count),
                        ("input_tokens", 100 * count),
                        ("output_tokens", 50 * count),
                        ("total_tokens", 150 * count),
                    ] {
                        counts.set_item(k, v)?;
                    }
                    let args = PyDict::new(py);
                    args.set_item("agent_id", "agent")?;
                    args.set_item("usage", usage.call((), Some(&counts))?)?;
                    args.set_item("model", "unknown")?;
                    s.call_method("record_sdk_usage", (), Some(&args))?;
                    s.call_method1("record_observed_llm_cost", (cost,))?;
                    Ok(())
                };
                let mut s = new_state()?;
                if resume {
                    record(&s, 10, 1.25)?;
                    s.getattr("run_record")?
                        .set_item("end_time", "2025-01-01T00:00:00+00:00")?;
                    s.call_method0("save_run_data")?;
                    s = new_state()?;
                    s.call_method0("hydrate_from_run_dir")?;
                }
                record(&s, 3, 0.75)?;
                s.getattr("vulnerability_reports")?.call_method1(
                    "append",
                    (data(py, json!({"title":"private","severity":"high"}))?,),
                )?;
                let target = pkg.getattr(name)?;
                let flag = format!("{name}_scan_ended_sent");
                {
                    let _missing = patch(&events, "executable", &returns(py, py.None())?)?;
                    target.call_method1("end", (&s, "budget_exceeded"))?;
                    assert!(!s.getattr(&flag)?.is_truthy()?);
                }
                let sent = returns(py, true)?;
                let _capture = patch(&target, "_send", &sent)?;
                target.call_method1("end", (&s, "user_exit"))?;
                target.call_method1("end", (&s,))?;
                sent.call_method0("assert_called_once")?;
                assert!(s.getattr(&flag)?.is_truthy()?);
                let args = sent.getattr("call_args")?.getattr("args")?;
                assert!(args.get_item(0)?.eq("scan_ended")?);
                let props = args.get_item(1)?;
                assert!(props.get_item("exit_reason")?.eq("budget_exceeded")?);
                assert!(props.get_item("severities")?.eq(["high"])?);
                let summary = props.get_item("usage")?;
                assert!(summary.eq(s
                    .call_method0("get_process_accounting")?
                    .get_item("usage")?)?);
                assert!(summary.get_item("requests")?.eq(3)?);
                assert!(summary.get_item("cost")?.eq(0.75)?);
                assert!(
                    (0.0..=2.0).contains(&props.get_item("duration_seconds")?.extract::<f64>()?)
                );
                let text = props.repr()?.to_string();
                assert!(!text.contains("private") && !text.contains("clock_ns"));
            }
        }
        Ok(())
    })
}
