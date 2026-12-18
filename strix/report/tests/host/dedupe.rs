use super::*;

#[test]
fn duplicate_checks_bind_exact_ids_and_isolate_model_settings() {
    host(|py, dir| {
        let d = py.import("strix.report.dedupe")?;
        let settings = py
            .import("strix.config.settings")?
            .getattr("DedupeSettings")?;
        let dedicated=settings.call((),Some(&kw!(py, "STRIX_DEDUPE_MODEL" => "openai/cheap", "DEDUPE_LLM_API_KEY" => "dedupe-key", "DEDUPE_LLM_API_BASE" => "https://dedupe.example/v1", "DEDUPE_LLM_EXTRA_HEADERS" => kw!(py, "X-Dedupe" => "yes"), "DEDUPE_LLM_EXTRA_BODY" => kw!(py, "service_tier" => "flex"))))?;
        let opts = d.call_method1("_dedupe_model_settings", (&dedicated, "openai/cheap", 300))?;
        assert_eq!(
            value(&opts.getattr("extra_headers")?)?,
            json!({"X-Dedupe":"yes"})
        );
        let extra = opts.getattr("extra_args")?;
        assert!(extra.is_none() || (!extra.contains("api_key")? && !extra.contains("api_base")?));
        assert_eq!(
            value(&opts.getattr("extra_body")?)?,
            json!({"service_tier":"flex"})
        );
        let mut provider = d.call_method1("resolve_dedupe_model", (&dedicated, "openai/cheap"))?;
        while provider.hasattr("_inner")? {
            provider = provider.getattr("_inner")?;
        }
        let client = provider.getattr("_client")?;
        assert!(client.getattr("api_key")?.eq("dedupe-key")?);
        assert!(client
            .getattr("base_url")?
            .str()?
            .to_string()
            .starts_with("https://dedupe.example/v1"));
        let config = d.call_method0("load_settings")?.call_method(
            "model_copy",
            (),
            Some(&kw!(py, "deep" => true)),
        )?;
        let llm = config.getattr("llm")?;
        llm.setattr("model", "openai/synthetic")?;
        llm.setattr("extra_headers", kw!(py, "X-Main" => "private"))?;
        llm.setattr("extra_body", kw!(py, "safety_identifier" => "main"))?;
        let _settings = fixed(&d, "load_settings", &config)?;
        for key in [None, Some("dedupe-key")] {
            let params = kw!(py, "STRIX_DEDUPE_MODEL" => "deepseek/cheap");
            if let Some(k) = key {
                params.set_item("DEDUPE_LLM_API_KEY", k)?;
            }
            let cfg = settings.call((), Some(&params))?;
            let mut model = d.call_method1("resolve_dedupe_model", (&cfg, "deepseek/cheap"))?;
            while model.hasattr("_inner")? {
                model = model.getattr("_inner")?;
            }
            assert_eq!(
                model
                    .getattr("api_key")?
                    .extract::<Option<String>>()?
                    .as_deref(),
                key
            );
        }
        let dedicated =
            settings.call((), Some(&kw!(py, "STRIX_DEDUPE_MODEL" => "deepseek/cheap")))?;
        let opts = d.call_method1(
            "_dedupe_model_settings",
            (&dedicated, "deepseek/cheap", 300),
        )?;
        assert!(opts.getattr("extra_body")?.is_none() && opts.getattr("extra_headers")?.is_none());
        let fallback = d.call_method1(
            "_dedupe_model_settings",
            (settings.call0()?, "openai/main", 300),
        )?;
        for k in ["extra_headers", "extra_body"] {
            assert!(fallback.getattr(k)?.eq(llm.getattr(k)?)?);
        }
        let event_loop = py.import("asyncio")?.call_method0("new_event_loop")?;
        let _configure = fixed(&d, "configure_sdk_model_defaults", py.None().bind(py))?;
        let model = py.import("unittest.mock")?.getattr("AsyncMock")?.call0()?;
        let _resolve = fixed(&d, "resolve_dedupe_model", &model)?;
        let id = "x".repeat(64);
        for (decision, expected, invalid) in [
            (json!({"is_duplicate":true,"duplicate_id":id}), true, false),
            (
                json!({"is_duplicate":false,"duplicate_id":id}),
                false,
                false,
            ),
            (
                json!({"is_duplicate":true,"duplicate_id":format!("{id}-unknown")}),
                false,
                true,
            ),
            (
                json!({"is_duplicate":"false","duplicate_id":id}),
                false,
                true,
            ),
            (
                json!({"is_duplicate":true,"duplicate_id":null}),
                false,
                true,
            ),
        ] {
            let ty = py
                .import("openai.types.responses")?
                .getattr("ResponseOutputMessage")?;
            ty.call_method(
                "model_rebuild",
                (),
                Some(&kw!(py, "_parent_namespace_depth" => 0)),
            )?;
            let msg=ty.call_method1("model_validate",(obj(py,json!({"id":"msg_1","role":"assistant","status":"completed","type":"message","content":[{"type":"output_text","text":decision.to_string(),"annotations":[]}]}))?,))?;
            let answer = py
                .import("types")?
                .getattr("SimpleNamespace")?
                .call((), Some(&kw!(py, "output" => [msg], "usage" => py.None())))?;
            model
                .getattr("get_response")?
                .setattr("return_value", answer)?;
            let task = d.call_method1(
                "check_duplicate",
                (fixture(py)?, obj(py, json!([{"id":id,"title":"Prior"}]))?),
            )?;
            let result = value(&event_loop.call_method1("run_until_complete", (task,))?)?;
            assert_eq!(result["is_duplicate"], expected);
            assert_eq!(result.get("error").is_some(), invalid);
        }
        assert!(model
            .getattr("get_response")?
            .getattr("await_count")?
            .eq(5)?);
        let tool = py.import("strix.tools.reporting.tool")?;
        let m = py.import("strix.report.state")?;
        let fields = py
            .import("json")?
            .call_method1("loads", (include_str!("../finding.json"),))?;
        let cases = [
            json!({"is_duplicate":"false","duplicate_id":"vuln-0001"}),
            json!({"is_duplicate":"true","duplicate_id":"vuln-0001"}),
            json!({"is_duplicate":1,"duplicate_id":"vuln-0001"}),
            json!({"is_duplicate":true,"duplicate_id":"vuln-9999"}),
            json!({"is_duplicate":true,"duplicate_id":""}),
            json!({"is_duplicate":true,"duplicate_id":null}),
            json!({"is_duplicate":true,"duplicate_id":["vuln-0001"]}),
            json!({"is_duplicate":true}),
            json!({"is_duplicate":false,"duplicate_id":"vuln-0001"}),
            json!({"is_duplicate":true,"duplicate_id":"vuln-0001"}),
        ];
        let ty = py
            .import("openai.types.responses")?
            .getattr("ResponseOutputMessage")?;
        for (index, mut decision) in cases.into_iter().enumerate() {
            let folder = dir.join(index.to_string());
            let s = state(py, &folder)?;
            let _state = replace(&m, "_global_report_state", &s)?;
            s.call_method1("add_vulnerability_report", ("Existing finding", "low"))?;
            decision["confidence"] = json!(0.95);
            decision["reason"] = json!("Synthetic");
            let msg=ty.call_method1("model_validate",(obj(py,json!({"id":"msg_1","role":"assistant","status":"completed","type":"message","content":[{"type":"output_text","text":decision.to_string(),"annotations":[]}]}))?,))?;
            let answer = py
                .import("types")?
                .getattr("SimpleNamespace")?
                .call((), Some(&kw!(py, "output" => [msg], "usage" => py.None())))?;
            model
                .getattr("get_response")?
                .setattr("return_value", answer)?;
            let task = tool.call_method("_do_create", (), Some(fields.cast()?))?;
            let result = value(&event_loop.call_method1("run_until_complete", (task,))?)?;
            assert_eq!(result["success"], index != 9, "{result}");
            let rows = file(&folder, "vulnerabilities.json");
            assert_eq!(
                rows.as_array().unwrap().len(),
                if index == 9 { 1 } else { 2 }
            );
            if index == 9 {
                assert_eq!(result["duplicate_of"], "vuln-0001");
            } else {
                assert_eq!(rows[1]["title"], "New finding");
                assert!(folder.join("vulnerabilities/vuln-0002.md").is_file());
            }
        }
        assert!(model
            .getattr("get_response")?
            .getattr("await_count")?
            .eq(15)?);
        event_loop.call_method0("close")?;
        Ok(())
    })
}

#[test]
fn dependency_comparison_uses_package_ecosystem_and_manifest() {
    host(|py, _| {
        let d = py.import("strix.report.dedupe")?;
        let event_loop = py.import("asyncio")?.call_method0("new_event_loop")?;
        let candidate = obj(
            py,
            json!({"cve":"CVE-2024-0001","dependency_metadata":{"package_name":"sample","package_ecosystem":"npm","manifest_path":"app/package.json"}}),
        )?;
        for (package, manifest, duplicate) in [
            ("other", "app/package.json", false),
            ("sample", "", true),
            ("sample", "other/package.json", false),
            ("sample", "app/package.json", true),
            ("", "", true),
        ] {
            let existing = obj(
                py,
                json!([{"id":"vuln-0001","title":"npm sample package","cve":"CVE-2024-0001","dependency_metadata":{"package_name":package,"package_ecosystem":"npm","manifest_path":manifest}}]),
            )?;
            let future = d.call_method1("check_duplicate", (&candidate, existing))?;
            let result = value(&event_loop.call_method1("run_until_complete", (future,))?)?;
            assert_eq!(result["is_duplicate"], duplicate);
            assert_eq!(result["confidence"], 1.0);
            if duplicate {
                assert_eq!(result["duplicate_id"], "vuln-0001");
            }
        }
        event_loop.call_method0("close")?;
        Ok(())
    })
}
