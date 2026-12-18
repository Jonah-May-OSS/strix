use super::*;

#[test]
fn model_catalog_refreshes_after_worker_failure_and_replacement() {
    host(|py, _| {
        let p = py.import("strix.report.pricing")?;
        let sdk = py.import("litellm")?;
        let lookup = |model: &str| {
            p.call_method1("pricing_models", (model,))?
                .extract::<Vec<String>>()
        };
        assert_eq!(lookup("deepseek-v4-flash")?, ["deepseek/deepseek-v4-flash"]);
        py.import("strix.interface.viewer.native")?
            .getattr("_stats_pipe")?
            .call_method0("close")?;
        assert!(sdk
            .getattr("model_cost")?
            .contains(&lookup("grok-4.20-reasoning")?[0])?);
        assert_eq!(lookup("minimax/MiniMax-M3")?[0], "minimax/MiniMax-M3");
        let _catalog = replace(
            &sdk,
            "model_cost",
            &obj(
                py,
                json!({"example":{"litellm_provider":"first","extra":"private-marker"}}),
            )?,
        )?;
        {
            let _fail = replace(&p, "terminal_stats", &broken(py)?)?;
            assert!(lookup("example")?.is_empty());
        }
        let (_guard, spy) = monitor(&p, "terminal_stats")?;
        assert_eq!(lookup("example")?, ["first/example"]);
        assert_eq!(lookup("example")?, ["first/example"]);
        let frames = calls(&spy)?;
        assert_eq!(frames.len(), 2);
        assert!(frames
            .iter()
            .all(|f| !String::from_utf8_lossy(f).contains("private-marker")));
        sdk.setattr(
            "model_cost",
            obj(py, json!({"example":{"litellm_provider":"second"}}))?,
        )?;
        assert_eq!(lookup("example")?, ["second/example"]);
        Ok(())
    })
}

#[test]
fn billing_rejects_corrupt_replies_without_consuming_pending_charges() {
    host(|py, _| {
        let p = py.import("strix.report.pricing")?;
        let receipts = p.getattr("StreamReceipts")?.call0()?;
        let response = kw!(py, "id" => "pending");
        let settle = || receipts.call_method1("settle", (PyDict::new(py), &response));
        for bad in [
            b"[null,null]".as_slice(),
            b"[]\t{}",
            b"[null,null]\t{\n}",
            b"[\tsame",
            b"[null,null]\t{\t}",
        ] {
            receipts.call_method1("remember", ("pending", kw!(py, "cost" => 0.75)))?;
            {
                let _guard = fixed(&p, "terminal_stats", &PyBytes::new(py, bad))?;
                assert!(settle().is_err());
                assert!(receipts
                    .call_method(
                        "remember",
                        ("pending", kw!(py, "cost" => 1.0)),
                        Some(&kw!(py, "block" => 128))
                    )
                    .is_err());
            }
            assert!(settle()?.eq(0.75)?);
            assert!(settle()?.is_none());
        }
        let (_watch, spy) = monitor(&p, "terminal_stats")?;
        let usage = json!({"prompt_tokens":9876,"cost":0.987654,"email":"private"});
        let headers =
            json!({"authorization":"private","llm_provider-x-litellm-response-cost":"0.0625"});
        let reply = obj(
            py,
            json!({"usage":usage,"_hidden_params":{"additional_headers":headers}}),
        )?;
        assert!(receipts
            .call_method1("settle", (kw!(py, "input" => "private"), reply))?
            .eq(0.0625)?);
        assert!(!String::from_utf8_lossy(&calls(&spy)?[0]).contains("private"));
        Ok(())
    })
}

#[test]
fn pending_costs_are_consumed_once_across_threads_and_restarts() {
    host(|py, _| {
        let p = py.import("strix.report.pricing")?;
        let r = p.getattr("StreamReceipts")?.call0()?;
        r.call_method1("remember", ("shared", kw!(py, "cost" => 0.25)))?;
        r.call_method1("remember", ("second", kw!(py, "cost" => 0.6)))?;
        let pipe = py
            .import("strix.interface.viewer.native")?
            .getattr("_stats_pipe")?;
        pipe.call_method0("close")?;
        let pool = py
            .import("concurrent.futures")?
            .getattr("ThreadPoolExecutor")?
            .call1((8,))?;
        let mut jobs = vec![];
        for _ in 0..16 {
            jobs.push(pool.call_method1(
                "submit",
                (
                    r.getattr("settle")?,
                    PyDict::new(py),
                    kw!(py, "id" => "shared"),
                ),
            )?);
        }
        pool.call_method0("shutdown")?;
        let mut charges = vec![];
        for job in jobs {
            if let Some(v) = job.call_method0("result")?.extract::<Option<f64>>()? {
                charges.push(v);
            }
        }
        assert_eq!(charges, [0.25]);
        let _guard = replace(&p, "terminal_stats", &broken(py)?)?;
        assert!(r
            .call_method1("settle", (PyDict::new(py), kw!(py, "id" => "second")))
            .is_err());
        drop(_guard);
        assert!(r
            .call_method1("settle", (PyDict::new(py), kw!(py, "id" => "second")))?
            .eq(0.6)?);
        Ok(())
    })
}

#[test]
fn cost_callbacks_handle_mappings_objects_and_stale_streams() {
    host(|py, dir| {
        let m = py.import("strix.report.state")?;
        let s = state(py, dir)?;
        let _guard = fixed(&m, "get_global_report_state", &s)?;
        let ns = py.import("types")?.getattr("SimpleNamespace")?;
        let response = ns.call(
            (),
            Some(&kw!(py, "usage" => ns.call((),Some(&kw!(py, "cost" => 1.2345)))?)),
        )?;
        let (_watch, spy) = monitor(&s, "record_observed_llm_cost")?;
        for (reply, cost) in [
            (response, 1.2345),
            (obj(py, json!({"usage":{"cost":0.125}}))?, 0.125),
            (
                obj(
                    py,
                    json!({"usage":{"cost":0,"is_byok":true,"cost_details":{"upstream_inference_cost":6.75e-6}}}),
                )?,
                6.75e-6,
            ),
        ] {
            m.call_method1("litellm_cost_callback", (PyDict::new(py), reply))?;
            spy.call_method1("assert_called_once_with", (cost,))?;
            spy.call_method0("reset_mock")?;
        }
        let receipts = m.getattr("streamed_openrouter_costs")?;
        receipts.call_method1("remember", ("old", kw!(py, "cost" => 0.7)))?;
        m.call_method1("set_global_report_state", (py.None(),))?;
        assert!(receipts
            .call_method1("settle", (PyDict::new(py), kw!(py, "id" => "old")))?
            .is_none());
        let l = ledger(py)?;
        let event = receipts.call_method(
            "remember",
            (
                py.None(),
                kw!(py, "prompt_tokens" => 1000, "cost" => 0.001),
                "first",
            ),
            Some(&kw!(py, "block" => 128)),
        )?;
        for _ in 0..128 {
            l.call_method1("record_provider", (&event,))?;
        }
        assert!(l.getattr("_offset")?.eq(128)?);
        let saved = l.call_method0("to_record")?;
        let u = py.import("strix.report.usage")?;
        {
            let _fail = replace(&u, "record_exchange", &broken(py)?)?;
            assert!(l.call_method1("hydrate", (&saved,)).is_err());
            assert!(l.call_method0("to_record").is_err());
        }
        assert!(l.call_method0("to_record")?.eq(&saved)?);
        l.call_method1("hydrate", (&saved,))?;
        saved
            .get_item("providers")?
            .get_item("first")?
            .set_item("requests", 0)?;
        assert_eq!(
            value(&l.call_method0("to_record")?)?["providers"]["first"]["requests"],
            128
        );
        Ok(())
    })
}

#[test]
fn configured_rates_and_dedicated_model_are_read_independently() {
    host(|py, dir| {
        let loader = py.import("strix.config.loader")?;
        let file = dir.join("config.json");
        let _override = replace(&loader, "_override", &path(py, &file)?)?;
        let _cached = replace(&loader, "_cached", py.None().bind(py))?;
        let env = py.import("os")?.getattr("environ")?;
        let names = [
            "STRIX_LLM",
            "LLM_API_KEY",
            "OPENAI_API_KEY",
            "LLM_API_BASE",
            "STRIX_DEDUPE_MODEL",
            "STRIX_DEDUPE_REASONING_EFFORT",
            "STRIX_LLM_INPUT_COST_PER_MTOK",
            "STRIX_LLM_OUTPUT_COST_PER_MTOK",
            "STRIX_LLM_CACHED_INPUT_COST_PER_MTOK",
        ];
        let original = env.call_method0("copy")?;
        for key in names {
            env.call_method1("pop", (key, py.None()))?;
        }
        let result = (|| -> PyResult<()> {
            let settings = py.import("strix.config.settings")?;
            let defaults = settings.getattr("DedupeSettings")?.call0()?;
            for key in ["model", "reasoning_effort", "api_key"] {
                assert!(defaults.getattr(key)?.is_none());
            }
            let config = json!({"STRIX_LLM":"gateway/unpriced-model","STRIX_DEDUPE_MODEL":"deepseek/cheap","STRIX_DEDUPE_REASONING_EFFORT":"minimal","STRIX_LLM_INPUT_COST_PER_MTOK":"2","STRIX_LLM_OUTPUT_COST_PER_MTOK":"8"});
            for from_file in [false, true] {
                if from_file {
                    for k in names {
                        env.call_method1("pop", (k, py.None()))?;
                    }
                    fs::write(&file, json!({"env":config}).to_string())?;
                } else {
                    env.call_method1("update", (obj(py, config.clone())?,))?;
                }
                loader.setattr("_cached", py.None())?;
                let loaded = loader.call_method0("load_settings")?;
                assert!(loaded
                    .getattr("dedupe")?
                    .getattr("model")?
                    .eq("deepseek/cheap")?);
                assert!(loaded
                    .getattr("dedupe")?
                    .getattr("reasoning_effort")?
                    .eq("minimal")?);
                assert!(loaded
                    .getattr("llm")?
                    .getattr("model")?
                    .eq("gateway/unpriced-model")?);
                let l = ledger(py)?;
                let row=py.import("agents.usage")?.getattr("Usage")?.call((),Some(&kw!(py, "requests" => 1, "input_tokens" => 1000, "output_tokens" => 200, "total_tokens" => 1200)))?;
                l.call_method(
                    "record",
                    (),
                    Some(&kw!(py, "agent_id" => "a", "usage" => row, "model" => "gateway/unpriced-model")),
                )?;
                assert!(l.getattr("total_cost")?.eq(0.0036)?);
            }
            for bad in ["invalid", "-1", "nan", "inf"] {
                env.set_item("STRIX_LLM_INPUT_COST_PER_MTOK", bad)?;
                assert!(settings.getattr("LlmSettings")?.call0().is_err());
            }
            Ok(())
        })();
        for key in names {
            env.call_method1("pop", (key, py.None()))?;
            if original.contains(key)? {
                env.set_item(key, original.get_item(key)?)?;
            }
        }
        result
    })
}

#[test]
fn billing_tries_the_qualified_model_before_the_bare_model() {
    host(|py, dir| {
        let m = py.import("strix.report.state")?;
        let sdk = py.import("litellm")?;
        let model = "anthropic/claude-sonnet-4.5";
        let qualified = format!("openrouter/{model}");
        let s = state(py, dir)?;
        let _guard = fixed(&m, "get_global_report_state", &s)?;
        let _catalog = replace(
            &sdk,
            "model_cost",
            &kw!(py,model=>PyDict::new(py),&qualified=>PyDict::new(py)).into_any(),
        )?;
        let kwargs = kw!(py, "model" => model, "litellm_params" => kw!(py, "custom_llm_provider" => "openrouter"));
        let response = obj(
            py,
            json!({"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}),
        )?;
        for (failures, expected) in [(0, Some(0.5)), (1, Some(0.025)), (2, None)] {
            let effects = PyList::empty(py);
            for _ in 0..failures {
                effects.append(py.get_type::<pyo3::exceptions::PyValueError>())?;
            }
            if let Some(cost) = expected {
                effects.append(cost)?;
            }
            let quote = mock(py, &kw!(py, "side_effect" => &effects))?;
            let _q = replace(&sdk, "completion_cost", &quote)?;
            let (_watch, spy) = monitor(&s, "record_observed_llm_cost")?;
            m.call_method1("litellm_cost_callback", (&kwargs, &response))?;
            let attempts = quote.getattr("call_args_list")?;
            assert_eq!(attempts.len()?, effects.len());
            for (i, name) in [qualified.as_str(), model]
                .iter()
                .take(effects.len())
                .enumerate()
            {
                assert!(attempts
                    .get_item(i)?
                    .getattr("kwargs")?
                    .get_item("model")?
                    .eq(*name)?);
            }
            if let Some(amount) = expected {
                spy.call_method1("assert_called_once_with", (amount,))?;
            } else {
                spy.call_method0("assert_not_called")?;
            }
        }
        Ok(())
    })
}
