use super::*;

#[test]
fn native_package_and_recovery() {
    host(|py, dir| {
        let package = py.import("strix.report")?;
        let path = package.getattr("__file__")?.extract::<String>()?;
        assert!(path.ends_with(".pyd") || path.ends_with(".so"));
        let s = state(py, dir)?;
        s.call_method1(
            "update_scan_final_fields",
            (
                "  Report summary  ",
                "Method",
                "Analysis",
                "Recommendations",
            ),
        )?;
        let saved = file(dir, "run.json");
        assert_eq!(saved["status"], "completed");
        assert_eq!(saved["scan_results"]["executive_summary"], "Report summary");
        let report = s.getattr("final_scan_result")?.extract::<String>()?;
        assert!(fs::read_to_string(dir.join("penetration_test_report.md"))?.contains(&report));
        restart(py)?;
        let resumed = state(py, dir)?;
        resumed.call_method0("hydrate_from_run_dir")?;
        assert!(resumed.getattr("final_scan_result")?.eq(report)?);
        assert!(resumed.getattr("end_time")?.eq(s.getattr("end_time")?)?);
        Ok(())
    })
}

#[test]
fn writer_preserves_large_numbers_and_unicode_across_restarts() {
    host(|py, dir| {
        let writer = py.import("strix.report.writer")?;
        let root = path(py, &dir.join("run-雪"))?;
        assert_eq!(writer.call_method1("read_run_record", (&root,))?.len()?, 0);
        let process = writer.getattr("_records")?.getattr("process")?;
        let id = 1u128 << 90;
        let meta = kw!(py,"note"=>"雪","run_id"=>id,"path"=>&root,"usage"=>1e-9,"scan_results"=>kw!(py,"executive_summary"=>"First\nLine 2\ttext"));
        let rows = PyList::new(py, [fixture(py)?])?;
        writer.call_method1("publish_run", (&root, &meta, &rows))?;
        assert!(writer.getattr("_records")?.getattr("process")?.is(&process));
        restart(py)?;
        meta.set_item("path", root.str()?)?;
        assert!(writer
            .call_method1("read_run_record", (&root,))?
            .eq(&meta)?);
        assert!(
            fs::read_to_string(dir.join("run-雪/penetration_test_report.md"))?
                .contains("First\nLine 2\ttext")
        );
        assert!(writer
            .call_method1("publish_run", (&root, kw!(py, "cost" => f64::NAN), &rows))
            .is_err());
        assert!(writer
            .call_method1("read_run_record", (&root,))?
            .eq(&meta)?);
        let warnings = writer.call_method(
            "publish_run",
            (&root, &meta, rows),
            Some(&kw!(py, "coverage" => kw!(py, "entries" => [f64::NAN]))),
        )?;
        assert_eq!(value(&warnings)?, json!(["coverage.json"]));
        for file in ["vulnerabilities.json", "findings.sarif"] {
            assert!(dir.join("run-雪").join(file).is_file());
        }
        Ok(())
    })
}

#[test]
fn rejects_bad_run_records_and_missing_binary() {
    host(|py, dir| {
        let writer = py.import("strix.report.writer")?;
        let root = path(py, dir)?;
        let env = py.import("os")?.getattr("environ")?;
        let old = env.get_item("STRIX_REPORT_BIN")?;
        env.set_item("STRIX_REPORT_BIN", "unavailable")?;
        let failure =
            writer.call_method1("publish_run", (&root, PyDict::new(py), PyList::empty(py)));
        env.set_item("STRIX_REPORT_BIN", old)?;
        assert!(failure
            .unwrap_err()
            .is_instance_of::<pyo3::exceptions::PyFileNotFoundError>(py));
        assert_eq!(fs::read_dir(dir)?.count(), 0);
        for (raw, message) in [("{bad", "unreadable"), ("[]", "not an object")] {
            fs::write(dir.join("run.json"), raw)?;
            assert!(writer
                .call_method1("read_run_record", (&root,))
                .unwrap_err()
                .to_string()
                .contains(message));
        }
        Ok(())
    })
}

#[test]
fn restore_validates_the_whole_snapshot_before_mutating() {
    host(|py, dir| {
        let s = state(py, dir)?;
        let before = s.getattr("run_record")?.call_method0("copy")?;
        fs::write(
            dir.join("run.json"),
            r#"{"start_time":"then","end_time":false,"llm_usage":{"cost":1.2300e-1,"extra":"unused"}}"#,
        )?;
        let index = dir.join("vulnerabilities.json");
        fs::write(&index, "[")?;
        assert!(s
            .call_method0("hydrate_from_run_dir")
            .unwrap_err()
            .to_string()
            .contains("vulnerabilities.json"));
        fs::write(index, "[]")?;
        let u = py.import("strix.report.usage")?;
        let bad = mock(
            py,
            &kw!(py,"return_value"=>PyBytes::new(py,b"ready\t{\"kind\":\"checkpoint\",\"cost\":10}\t{\"record\":{\"llm_usage\":{\"cost\":10,\"agents\":[]}},\"findings\":null}")),
        )?;
        for replacement in [broken(py)?, bad] {
            let _patch = replace(&u, "record_exchange", &replacement)?;
            assert!(s.call_method0("hydrate_from_run_dir").is_err());
            assert!(s.getattr("run_record")?.eq(&before)?);
            assert_eq!(s.getattr("_llm_usage")?.getattr("_journal")?.len()?, 0);
            assert!(s.getattr("final_scan_result")?.is_none());
        }
        let (_patch, spy) = monitor(&u, "record_exchange")?;
        s.call_method0("hydrate_from_run_dir")?;
        spy.call_method0("assert_called_once")?;
        let frame = spy
            .getattr("call_args")?
            .getattr("args")?
            .get_item(0)?
            .extract::<Vec<u8>>()?;
        assert!(
            frame.starts_with(b"restore\t") && !String::from_utf8_lossy(&frame).contains("unused")
        );
        assert!(s.getattr("start_time")?.eq("then")? && s.getattr("end_time")?.is_none());
        let data = value(&s.getattr("run_record")?)?;
        assert_eq!(data["llm_usage"]["cost"], 0.123);
        assert!(data["llm_usage"].get("extra").is_none());
        Ok(())
    })
}

#[test]
fn stale_withdrawal_cannot_delete_republished_markdown() {
    host(|py, dir| {
        let s = state(py, dir)?;
        s.setattr("vulnerability_reports", PyList::new(py, [fixture(py)?])?)?;
        s.call_method0("save_run_data")?;
        let markdown = dir.join("vulnerabilities/vuln-0001.md");
        let prior = fs::read(&markdown)?;
        let index = dir.join("vulnerabilities.json");
        let initial = fs::read(&index)?;
        let callback = pyo3::types::PyCFunction::new_closure(
            py,
            None,
            None,
            move |args: &Bound<'_, PyTuple>, _: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
                assert_eq!(fs::read_to_string(&index)?.trim(), "[]");
                restart(args.py())?;
                fs::write(&index, &initial)?;
                Ok(())
            },
        )?;
        s.setattr("vulnerability_deleted_callback", callback)?;
        s.call_method(
            "delete_vulnerability_report",
            ("vuln-0001",),
            Some(&kw!(py, "delete_reason" => "withdraw")),
        )?;
        assert_eq!(fs::read(markdown)?, prior);
        Ok(())
    })
}

#[test]
fn private_settings_and_saved_roster_never_cross_the_pipe() {
    host(|py, dir| {
        let s = state(py, dir)?;
        let data = s.getattr("run_record")?;
        data.set_item("scan_results", json!({}).to_string())?;
        s.call_method1(
            "set_scan_config",
            (kw!(py,"skills"=>("a","b"),"non_interactive"=>1,"secret"=>"private"),),
        )?;
        let config = value(&data)?;
        assert_eq!(config["status"], "running");
        assert_eq!(config["skills"], json!(["a", "b"]));
        assert_eq!(config["non_interactive"], true);
        assert_eq!(config["diff_scope"], json!({"active":false}));
        assert!(config.get("scan_results").is_none());
        fs::create_dir(dir.join(".state"))?;
        fs::write(
            dir.join(".state/agents.json"),
            r#"{"statuses":{"id":"completed"},"names":{"id":"Local reviewer"}}"#,
        )?;
        let writer = py.import("strix.report.writer")?;
        let (_patch, spy) = monitor(&writer.getattr("_records")?, "exchange")?;
        let tools = py.import("strix.tools.coverage.tools")?;
        tools.call_method1(
            "hydrate_coverage_from_disk",
            (path(py, &dir.join(".state"))?,),
        )?;
        let opts = kw!(py,
            "surface" => "Example",
            "risk_area" => "SQL injection",
            "outcome" => "no_issue_found",
            "evidence" => "Example reviewed",
            "agent_id" => "id",
            "agent_name" => "Tester",
        );
        tools.call_method("_record_impl", (), Some(&opts))?;
        s.call_method0("_write_artifacts")?;
        let frames = calls(&spy)?;
        assert_eq!(frames.len(), 1);
        assert!(frames[0].starts_with(b"publish-accounted\t"));
        assert_eq!(
            file(dir, "coverage.json")["entries"][0]["risk_area"],
            "SQL injection"
        );
        tools.call_method1(
            "hydrate_coverage_from_disk",
            (path(py, &dir.join(".state"))?,),
        )?;
        let row =
            kw!(py, "name" => "local", "tool_count" => 3, "dead" => false, "auth" => "private");
        s.call_method1("record_mcp_connections", (["local"],))?;
        s.call_method1("record_mcp_connection_status", ([&row],))?;
        row.set_item("dead", true)?;
        assert_eq!(
            file(dir, "run.json")["mcp_connection_status"],
            json!([{"name":"local","tool_count":3,"dead":false}])
        );
        let (_patch2, saves) = monitor(&s, "save_run_data")?;
        s.call_method1("record_mcp_connections", (["local"],))?;
        s.call_method1(
            "record_mcp_connection_status",
            ([kw!(py, "name" => "local", "tool_count" => 3, "dead" => false)],),
        )?;
        saves.call_method0("assert_not_called")?;
        s.call_method1("record_mcp_connection_status", ([row],))?;
        saves.call_method0("assert_called_once")?;
        assert_eq!(
            file(dir, "coverage.json")["machine_observed"]["agents"][0]["agent_name"],
            "Local reviewer"
        );
        for frame in calls(&spy)? {
            let text = String::from_utf8_lossy(&frame);
            assert!(!text.contains("private") && !text.contains("Local reviewer"));
        }
        Ok(())
    })
}

#[test]
fn worker_deadline_can_be_disarmed_and_rearmed() {
    host(|py, _| {
        let child = mock(
            py,
            &kw!(py, "spec" => py.import("subprocess")?.getattr("Popen")?),
        )?;
        let event = py.import("threading")?.call_method0("Event")?;
        child
            .getattr("kill")?
            .setattr("side_effect", event.getattr("set")?)?;
        let timer = py
            .import("strix.interface.viewer.native")?
            .getattr("_Deadline")?
            .call1((&child,))?;
        timer.call_method1("arm", (30,))?;
        timer.call_method1("arm", (py.None(),))?;
        assert!(!event.call_method0("is_set")?.is_truthy()?);
        timer.call_method1("arm", (0,))?;
        assert!(event.call_method1("wait", (5,))?.is_truthy()?);
        timer.call_method0("close")?;
        child
            .getattr("kill")?
            .call_method0("assert_called_once_with")?;
        Ok(())
    })
}

#[test]
fn prepared_run_metadata_rejects_unrelated_configuration() {
    host(|py, dir| {
        let setup = py.import("strix.interface.scan_setup")?;
        let root = path(py, &dir.join("nested"))?;
        let _path = fixed(&setup, "run_dir_for", &root)?;
        let fields = obj(
            py,
            json!({"targets_info":[],"scan_mode":"quick","instruction":"full","user_instruction":"original","non_interactive":true,"scope_mode":"auto","diff_base":null,"workspace_mount":{"path":"example"},"workspace_files":["sample"],"diff_scope":{"active":true}}),
        )?;
        let args = py
            .import("argparse")?
            .getattr("Namespace")?
            .call((), Some(fields.cast()?))?;
        args.setattr("run_name", "nested")?;
        args.setattr("extra", "private")?;
        setup.call_method1("_persist_run_record", (args,))?;
        let saved = file(dir, "nested/run.json");
        for (key, v) in value(&fields)?.as_object().unwrap() {
            assert_eq!(&saved[key], v);
        }
        assert_eq!(saved["run_id"], "nested");
        assert!(saved.get("extra").is_none());
        fields.set_item("secret", "private")?;
        assert!(py
            .import("strix.report.writer")?
            .call_method1("prepare_run_record", (root, "nested", "metered", fields))
            .is_err());
        assert_eq!(file(dir, "nested/run.json"), saved);
        Ok(())
    })
}

#[test]
fn public_finding_request_preserves_the_callers_history() {
    host(|py, _| {
        let writer = py.import("strix.report.writer")?;
        let original = json!({
            "report": {"id":"vuln-0001","title":"Example","severity":"low"},
            "history": [{"id":"vuln-0002","reason":"private-note"}, null],
            "reason":"Withdrawn", "agent_id":"author"
        });
        let payload = obj(py, original.clone())?;
        let (_watch, spy) = monitor(&writer.getattr("_records")?, "exchange")?;
        let result = writer.call_method1("finding_record", ("deletion", &payload))?;
        assert!(result.get_item("entry")?.get_item("id")?.eq("vuln-0001")?);
        assert_eq!(value(&payload)?, original);
        assert!(!String::from_utf8_lossy(&calls(&spy)?[0]).contains("private-note"));
        assert!(writer.getattr("finish_withdrawal")?.is_callable());
        Ok(())
    })
}
