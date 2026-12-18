use super::*;

#[test]
fn rejected_withdrawal_restores_identity_and_reserved_ids() {
    host(|py, dir| {
        let s = state(py, dir)?;
        let key = "deleted_vulnerability_reports";
        let old = kw!(py, "id" => "vuln-0002", "number" => (1u128<<87)+1, "reason" => "prior-only");
        let history = PyList::new(
            py,
            [
                py.None().into_bound(py),
                old.clone().into_any(),
                "legacy".into_pyobject(py)?.into_any(),
            ],
        )?;
        s.getattr("run_record")?.set_item(key, &history)?;
        s.setattr("vulnerability_reports", PyList::new(py, [fixture(py)?])?)?;
        s.call_method0("save_run_data")?;
        let options = kw!(py, "delete_reason" => "duplicate");
        s.setattr("vulnerability_deleted_callback", broken(py)?)?;
        assert!(s
            .call_method(
                "delete_vulnerability_report",
                ("vuln-0001",),
                Some(&options)
            )
            .is_err());
        assert!(s.getattr("run_record")?.get_item(key)?.is(&history));
        let writer = py.import("strix.report.writer")?;
        assert!(writer
            .call_method1("read_run_record", (path(py, dir)?,))?
            .get_item(key)?
            .eq(&history)?);
        restart(py)?;
        s.setattr("vulnerability_deleted_callback", py.None())?;
        s.call_method(
            "delete_vulnerability_report",
            ("vuln-0001",),
            Some(&options),
        )?;
        assert_eq!(file(dir, "vulnerabilities.json"), json!([]));
        assert!(!fs::read_to_string(dir.join("vulnerabilities.csv"))?.contains("vuln-0001"));
        let entries = writer
            .call_method1("read_run_record", (path(py, dir)?,))?
            .get_item(key)?;
        assert!(entries.get_item(0)?.eq(old)?);
        assert!(entries.get_item(1)?.get_item("id")?.eq("vuln-0001")?);
        restart(py)?;
        let resumed = state(py, dir)?;
        resumed.call_method0("hydrate_from_run_dir")?;
        let (_patch, spy) = monitor(&writer.getattr("_records")?, "exchange")?;
        assert!(resumed
            .call_method1("add_vulnerability_report", ("New", "low"))?
            .eq("vuln-0003")?);
        let frames = calls(&spy)?;
        let create: Vec<_> = frames
            .iter()
            .filter(|v| v.starts_with(b"finding-"))
            .collect();
        assert_eq!(create.len(), 1);
        assert!(!String::from_utf8_lossy(create[0]).contains("prior-only"));
        assert!(dir.join("vulnerabilities/vuln-0003.md").exists());
        Ok(())
    })
}

#[test]
fn callback_rejection_is_retryable_and_revisions_preserve_identity() {
    host(|py, dir| {
        let s = state(py, dir)?;
        let data = kw!(py, "title" => "Original", "severity" => "high", "http_exchange_ids" => ["1042"], "confidence" => "medium", "confidence_rationale" => "Old reason", "cvss_breakdown" => kw!(py, "attack_vector" => "network"));
        s.setattr("vulnerability_found_callback", broken(py)?)?;
        assert!(s
            .call_method("add_vulnerability_report", (), Some(&data))
            .is_err());
        assert_eq!(s.getattr("vulnerability_reports")?.len()?, 0);
        s.setattr("vulnerability_found_callback", py.None())?;
        let id = s.call_method("add_vulnerability_report", (), Some(&data))?;
        let original = s.getattr("vulnerability_reports")?.get_item(0)?;
        let prior = value(&original)?;
        let changes = obj(
            py,
            json!({"title":"Revised","http_exchange_ids":["1088"],"confidence":"high","severity":"CRITICAL","cvss":9.8,"severity_change_conditions":"New conditions","id":"vuln-9999","finding_class":"static"}),
        )?;
        s.setattr("vulnerability_updated_callback", broken(py)?)?;
        assert!(s
            .call_method1("update_vulnerability_report", (&id, &changes))
            .is_err());
        assert_eq!(value(&original)?, prior);
        s.setattr("vulnerability_updated_callback", py.None())?;
        assert!(s
            .call_method1("update_vulnerability_report", ("missing", &changes))?
            .is_none());
        let updated = s.call_method1("update_vulnerability_report", (&id, &changes))?;
        assert!(updated.is(&original));
        let row = value(&updated)?;
        assert_eq!(row["id"], prior["id"]);
        assert_eq!(row["finding_class"], prior["finding_class"]);
        assert_eq!(row["severity"], "critical");
        assert_eq!(row["http_exchange_ids"], json!(["1088"]));
        assert!(row["updated_at"].is_string());
        assert_eq!(row["severity_change_conditions"], "New conditions");
        assert_eq!(row["update_history"].as_array().unwrap().len(), 1);
        assert_eq!(
            row["update_history"][0]["dropped_fields"],
            json!(["confidence_rationale", "cvss_breakdown"])
        );
        assert!(row.get("confidence_rationale").is_none() && row.get("cvss_breakdown").is_none());
        let md = fs::read_to_string(dir.join("vulnerabilities/vuln-0001.md"))?;
        assert!(
            !md.contains("Old reason")
                && md.contains("Dropped as superseded: confidence_rationale, cvss_breakdown")
        );
        Ok(())
    })
}

#[test]
fn timing_projection_only_exposes_selected_fields() {
    host(|py, dir| {
        let m = py.import("strix.report.state")?;
        let s = state(py, dir)?;
        let _guard = fixed(&m, "get_global_report_state", &s)?;
        let start = py
            .import("datetime")?
            .getattr("datetime")?
            .call_method1("fromisoformat", ("2026-10-19T12:00:00+00:00",))?;
        let fields = kw!(py, "started_at" => start, "model" => "example", "provider" => "openrouter", "details" => kw!(py, "upstream_provider" => "Together"), "agent_id" => "a", "duration_ms" => 4200, "status_code" => 200, "input_tokens" => 90000, "cached_input_tokens" => 85000, "output_tokens" => 600, "outcome" => "success", "time_to_first_token_ms" => 900, "response_id" => "private", "retry_attempt" => 0);
        let event = py
            .import("types")?
            .getattr("SimpleNamespace")?
            .call((), Some(&fields))?;
        m.call_method1("record_llm_request", (event,))?;
        let result = value(&s.getattr("run_record")?)?;
        let row = &result["llm_requests"][0];
        assert_eq!(row["provider"], "Together");
        assert_eq!(row["cached_tokens"], 85000);
        assert_eq!(row["ttft_ms"], 900);
        assert!(row.get("response_id").is_none());
        Ok(())
    })
}

#[test]
fn rollback_reports_both_failures_and_retains_the_finding() {
    host(|py, dir| {
        let m = py.import("strix.report.state")?;
        let s = state(py, dir)?;
        let original = fixture(py)?;
        s.setattr("vulnerability_reports", PyList::new(py, [&original])?)?;
        let _guard = replace(&m, "publish_run", &broken(py)?)?;
        let (_monitor, callback) = monitor(&s, "save_run_data")?;
        s.setattr("vulnerability_deleted_callback", &callback)?;
        let err = s
            .call_method(
                "delete_vulnerability_report",
                ("vuln-0001",),
                Some(&kw!(py, "delete_reason" => "withdraw")),
            )
            .unwrap_err();
        assert!(err
            .value(py)
            .is_instance(&m.getattr("ReportRollbackError")?)?);
        assert!(err
            .value(py)
            .getattr("cause")?
            .is_instance_of::<pyo3::exceptions::PyOSError>());
        assert!(err.cause(py).is_some());
        callback.call_method0("assert_not_called")?;
        assert!(s
            .getattr("vulnerability_reports")?
            .get_item(0)?
            .is(&original));
        assert!(!s
            .getattr("run_record")?
            .contains("deleted_vulnerability_reports")?);
        Ok(())
    })
}
