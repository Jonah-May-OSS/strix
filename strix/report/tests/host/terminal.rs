use super::*;

fn with_stats(test: impl FnOnce(Python<'_>, Obj<'_>, Obj<'_>, Obj<'_>) -> PyResult<()>) {
    host(|py, _| {
        let utils = py.import("strix.interface.utils")?;
        let native = py.import("strix.interface.viewer.native")?;
        let ns = py.import("types")?.getattr("SimpleNamespace")?;
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let config = py.import("strix.config")?;
        let settings = ns.call0()?;
        let llm = ns.call0()?;
        llm.setattr("model", "sample")?;
        llm.setattr("effort_models", PyList::empty(py))?;
        settings.setattr("llm", llm)?;
        let load = config.getattr("load_settings")?;
        let stats = native.getattr("terminal_stats")?;
        let wrapped = mock.call((), Some(&kw!(py,"wraps"=>&stats)))?;
        config.setattr(
            "load_settings",
            mock.call((), Some(&kw!(py,"return_value"=>settings)))?,
        )?;
        native.setattr("terminal_stats", &wrapped)?;
        let result = test(py, utils.into_any(), ns.call0()?, wrapped);
        native.setattr("terminal_stats", stats)?;
        config.setattr("load_settings", load)?;
        result
    })
}

#[test]
fn snapshots_are_private_and_do_not_share_mutable_text() {
    with_stats(|py, utils, state, wrapped| {
        let usage = obj(
            py,
            json!({"requests":1,"input_tokens":1234,"output_tokens":100,
            "input_tokens_details":[{"cached_tokens":88,"metadata":"private metadata"}]}),
        )?;
        state.setattr(
            "run_record",
            kw!(py,"auth_mode"=>"metered","llm_usage"=>&usage),
        )?;
        state.setattr(
            "vulnerability_reports",
            obj(py, json!([{"severity":"high","title":"private title"}]))?,
        )?;
        let live = || utils.call_method1("build_live_stats_text", (&state,));
        live()?.call_method1("append", ("modified",))?;
        usage
            .get_item("input_tokens_details")?
            .get_item(0)?
            .set_item("metadata", "changed metadata")?;
        let text = live()?.getattr("plain")?.extract::<String>()?;
        assert!(wrapped.getattr("call_count")?.eq(1)?);
        assert!(
            !text.contains("modified")
                && text.contains("Input Tokens 1.2K")
                && text.contains("Cached Tokens 88")
        );
        let payload = value(&py.import("json")?.call_method1(
            "loads",
            (wrapped.getattr("call_args")?.getattr("args")?.get_item(1)?,),
        )?)?;
        assert!(!payload.to_string().contains("private title"));
        assert_eq!(
            payload["usage"]["input_tokens_details"],
            json!({"cached_tokens":88})
        );
        usage.set_item("input_tokens", 2000)?;
        assert!(live()?.getattr("plain")?.contains("Input Tokens 2.0K")?);
        assert!(utils
            .call_method1("build_final_stats_text", (&state,))?
            .getattr("plain")?
            .contains("Total: 1")?);
        assert!(wrapped.getattr("call_count")?.eq(3)?);
        Ok(())
    })
}

#[test]
fn startup_and_statistics_share_one_usage_snapshot() {
    with_stats(|py, utils, state, _| {
        state.setattr("run_record", kw!(py,"auth_mode"=>"metered"))?;
        state.setattr("vulnerability_reports", PyList::empty(py))?;
        let snapshots = obj(py, json!([{"requests":0},{"requests":1}]))?;
        let getter = py
            .import("unittest.mock")?
            .getattr("Mock")?
            .call((), Some(&kw!(py,"side_effect"=>snapshots)))?;
        state.setattr("get_total_llm_usage", &getter)?;
        let options = kw!(py,"startup_phase"=>"Starting");
        let live = || {
            utils
                .call_method("build_live_stats_text", (&state,), Some(&options))?
                .getattr("plain")?
                .extract::<String>()
        };
        assert!(live()?.starts_with("Starting...\n\nModel "));
        assert!(!live()?.contains("Starting..."));
        assert!(getter.getattr("call_count")?.eq(2)?);
        Ok(())
    })
}

#[test]
fn statistics_worker_reuses_restarts_and_closes() {
    host(|py, _| {
        let binary = py
            .import("strix.report.writer")?
            .call_method0("reporter_path")?;
        let native = py.import("strix.interface.viewer.native")?;
        let pipe = native.getattr("_stats_pipe")?;
        let request = PyBytes::new(py, br#"{"kind":"final","severities":[]}"#);
        let stats = || native.call_method1("terminal_stats", (&binary, &request));
        let result = (|| -> PyResult<_> {
            let first = stats()?;
            let child = pipe.getattr("process")?;
            assert!(!child.is_none() && stats()?.eq(&first)?);
            assert!(pipe.getattr("process")?.is(&child));
            child.call_method0("kill")?;
            child.call_method1("wait", (5,))?;
            assert!(stats()?.eq(&first)?);
            let replacement = pipe.getattr("process")?;
            assert!(!replacement.is_none() && !replacement.is(&child));
            Ok(replacement)
        })();
        pipe.call_method0("close")?;
        assert!(!result?.call_method0("poll")?.is_none());
        assert!(pipe.getattr("process")?.is_none());
        Ok(())
    })
}
