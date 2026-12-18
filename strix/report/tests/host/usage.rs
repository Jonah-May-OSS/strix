use super::*;

#[test]
fn subscriptions_and_rate_changes_invalidate_the_cached_cost() {
    host(|py, _| {
        let u = py.import("strix.report.usage")?;
        let _unpriced = fixed(&u, "_configured_prices", &obj(py, json!([null, null]))?)?;
        let _models = fixed(&u, "pricing_models", &obj(py, json!(["local/example"]))?)?;
        let _quote = fixed(&u, "sdk_quote", &obj(py, json!(0.1))?)?;
        let l = ledger(py)?;
        tokens(&l, "first", 1000, "demo")?;
        assert!(l.getattr("total_cost")?.eq(0.1)?);
        let _rate = fixed(
            &u,
            "_configured_prices",
            &obj(py, json!(["demo", [2, 0, null]]))?,
        )?;
        assert!(l.getattr("total_cost")?.eq(0.002)?);
        l.setattr("zero_cost", true)?;
        assert_eq!(
            value(&l.call_method0("to_record")?)?["agents"][0]["cost"],
            0.0
        );
        l.setattr("zero_cost", false)?;
        tokens(&l, "first", 2000, "demo")?;
        assert!(l.getattr("total_cost")?.eq(0.006)?);
        l.call_method1("hydrate", (PyDict::new(py),))?;
        assert!(l.getattr("total_cost")?.eq(0.0)?);
        l.setattr("zero_cost", true)?;
        let (_guard, spy) = monitor(&u, "sdk_quote")?;
        tokens(&l, "a", 1000, "demo")?;
        l.call_method1("record_observed_cost", (4.2,))?;
        spy.call_method0("assert_not_called")?;
        assert!(l.getattr("total_cost")?.eq(0.0)?);
        assert_eq!(value(&l.call_method0("to_record")?)?["total_tokens"], 1003);
        Ok(())
    })
}

#[test]
fn lost_ledger_reply_does_not_reuse_a_stale_cost() {
    host(|py, _| {
        let u = py.import("strix.report.usage")?;
        let l = ledger(py)?;
        tokens(&l, "a", 1000, "")?;
        let first = value(&l.call_method0("to_record")?)?;
        l.call_method1("record_observed_cost", (1.23,))?;
        let lose = pyo3::types::PyCFunction::new_closure(
            py,
            None,
            None,
            |args: &Bound<'_, PyTuple>, _: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
                args.py()
                    .import("strix.report.writer")?
                    .call_method1("record_exchange", (args.get_item(0)?,))?;
                Err(pyo3::exceptions::PyOSError::new_err("response lost"))
            },
        )?;
        {
            let _guard = replace(&u, "record_exchange", &lose)?;
            assert!(l.getattr("total_cost").is_err());
        }
        let restored = value(&l.call_method0("to_record")?)?;
        assert_eq!(restored["observed_cost"], 1.23);
        assert_eq!(restored["requests"], first["requests"]);
        {
            let _guard = fixed(
                &u,
                "record_exchange",
                PyBytes::new(py, b"ready\tpartial\t{}").as_any(),
            )?;
            assert!(l.call_method1("hydrate", (PyDict::new(py),)).is_err());
        }
        restart(py)?;
        assert_eq!(value(&l.call_method0("to_record")?)?, restored);
        Ok(())
    })
}

#[test]
fn publication_replays_after_a_lost_receipt_and_compacts_once() {
    host(|py, dir| {
        let u = py.import("strix.report.usage")?;
        let w = py.import("strix.report.writer")?;
        let l = ledger(py)?;
        l.call_method1(
            "hydrate",
            (obj(
                py,
                json!({"cost":1.0,"observed_cost":1.0,"requests":5}),
            )?,),
        )?;
        let old = l.getattr("_id")?;
        let event = callback_row(
            py,
            &obj(
                py,
                json!({"prompt_tokens":1000,"prompt_tokens_details":{"cached_tokens":500},"cost":0.01}),
            )?,
        )?;
        for _ in 0..80 {
            l.call_method1("record_provider", (&event,))?;
        }
        l.call_method1("record_observed_cost", (0.75,))?;
        let before = l.getattr("_journal")?;
        let record = obj(py, json!({"llm_usage":{"private":"do not send"}}))?;
        let root = path(py, dir)?;
        let publish = || {
            w.call_method(
                "publish_run",
                (&root, &record, PyList::empty(py)),
                Some(&kw!(py, "ledger" => &l)),
            )
        };
        let lose = pyo3::types::PyCFunction::new_closure(
            py,
            None,
            None,
            |args: &Bound<'_, PyTuple>, _: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
                let frame = args.get_item(0)?.extract::<Vec<u8>>()?;
                assert!(
                    frame.starts_with(b"publish-accounted\t")
                        && !String::from_utf8_lossy(&frame).contains("do not send")
                );
                let reply = args
                    .py()
                    .import("strix.report.writer")?
                    .call_method1("record_exchange", (args.get_item(0)?,))?
                    .extract::<Vec<u8>>()?;
                assert!(reply.starts_with(b"compact\t"));
                Err(pyo3::exceptions::PyOSError::new_err("lost"))
            },
        )?;
        {
            let _guard = replace(&u, "record_exchange", &lose)?;
            assert!(publish().is_err());
        }
        assert_eq!(value(&record)?["llm_usage"]["private"], "do not send");
        assert!(l.getattr("_journal")?.eq(before)? && l.getattr("_id")?.eq(&old)?);
        assert!(l.getattr("_offset")?.eq(1)?);
        assert_eq!(file(dir, "run.json")["llm_usage"]["cost"], 1.75);
        restart(py)?;
        assert_eq!(publish()?.len()?, 0);
        assert_eq!(l.getattr("_journal")?.len()?, 1);
        assert!(!l.getattr("_id")?.eq(old)?);
        restart(py)?;
        assert_eq!(
            value(&l.call_method0("to_record")?)?,
            file(dir, "run.json")["llm_usage"]
        );
        let delta = value(&l.call_method0("process_totals")?)?;
        assert_eq!(delta["usage"]["cost"], 0.75);
        assert_eq!(delta["providers"]["p".repeat(900)]["requests"], 80.0);
        Ok(())
    })
}

#[test]
fn sdk_snapshots_round_trip_nested_counts_and_cached_tokens() {
    host(|py, _| {
        let l = ledger(py)?;
        let sdk = py.import("agents.usage")?;
        let total = sdk.getattr("Usage")?.call0()?;
        for i in 0..12 {
            let row = usage(py, i + 10)?;
            row.getattr("input_tokens_details")?
                .setattr("cached_tokens", i)?;
            row.getattr("output_tokens_details")?
                .setattr("reasoning_tokens", 1)?;
            total.call_method1("add", (&row,))?;
            l.call_method(
                "record",
                (),
                Some(&kw!(py, "agent_id" => (i%2).to_string(), "usage" => row)),
            )?;
        }
        let nested = sdk.getattr("Usage")?.call0()?;
        nested.call_method1("add", (&total,))?;
        l.call_method(
            "record",
            (),
            Some(&kw!(py, "agent_id" => "other", "usage" => &nested)),
        )?;
        total.call_method1("add", (nested,))?;
        let snapshot = l.call_method0("to_record")?;
        for (key, expected) in sdk
            .call_method1("serialize_usage", (total,))?
            .cast::<PyDict>()?
            .iter()
        {
            assert!(snapshot.get_item(key)?.eq(expected)?);
        }
        let resumed = ledger(py)?;
        resumed.call_method1("hydrate", (&snapshot,))?;
        assert!(resumed.call_method0("to_record")?.eq(snapshot)?);
        Ok(())
    })
}

#[test]
fn legacy_import_is_bound_to_the_original_snapshot() {
    host(|py, dir| {
        let u = py.import("strix.report.usage")?;
        let _models = fixed(&u, "pricing_models", &obj(py, json!(["local/demo"]))?)?;
        let entry = json!({"input_tokens":10,"output_tokens":3});
        let saved = obj(
            py,
            json!({"observed_cost":3.0,"agents":[
            {"agent_id":"a","model":"demo","cost":1.0,"request_usage_entries":[entry,entry]},
            {"agent_id":"b","model":"demo","cost":2.0,"request_usage_entries":[entry]}]}),
        )?;
        let l = ledger(py)?;
        let during_quote = l.clone().unbind();
        let row = saved.get_item("agents")?.get_item(0)?.unbind();
        let mutate = pyo3::types::PyCFunction::new_closure(
            py,
            None,
            None,
            move |args: &Bound<'_, PyTuple>, _: Option<&Bound<'_, PyDict>>| -> PyResult<f64> {
                assert!(during_quote
                    .bind(args.py())
                    .getattr("total_cost")?
                    .eq(0.0)?);
                row.bind(args.py()).set_item("agent_id", "replacement")?;
                Ok(0.001)
            },
        )?;
        let _mutate = replace(&u, "sdk_quote", &mutate)?;
        let (_watch, quotes) = monitor(&u, "sdk_quote")?;
        let result = l.call_method1("hydrate", (&saved,))?;
        quotes.call_method0("assert_called_once")?;
        assert_eq!(value(&saved)?["agents"][0]["agent_id"], "replacement");
        let rows = value(&result)?;
        assert_eq!(rows["agents"][0]["agent_id"], "a");
        assert_eq!(rows["agents"][0]["estimated_cost"], 1.0);
        assert_eq!(rows["agents"][1]["estimated_cost"], 2.0);
        assert_eq!(
            rows["agents"][0]["request_usage_entries"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        restart(py)?;
        assert!(l.call_method0("to_record")?.eq(&result)?);
        result.set_item("extra", "private")?;
        let root = path(py, dir)?;
        py.import("strix.report.writer")?.call_method1(
            "publish_run",
            (&root, kw!(py, "llm_usage" => result), PyList::empty(py)),
        )?;
        let _guard = replace(&u, "terminal_stats", &broken(py)?)?;
        let _stop = replace(
            py.import("agents.usage")?.as_any(),
            "deserialize_usage",
            &broken(py)?,
        )?;
        let restored = l.call_method1("restore_report", (root,))?;
        assert!(!l
            .getattr("_journal")?
            .str()?
            .to_string()
            .contains("private"));
        restart(py)?;
        assert!(l
            .call_method0("to_record")?
            .eq(restored.get_item("record")?.get_item("llm_usage")?)?);
        Ok(())
    })
}

#[test]
fn usage_plans_batch_quotes_and_replay_without_calling_the_sdk() {
    host(|py, _| {
        let u = py.import("strix.report.usage")?;
        let sdk = py.import("litellm")?;
        let _models = fixed(&u, "pricing_models", &obj(py, json!(["local/demo"]))?)?;
        let l = ledger(py)?;
        let total = py.import("agents.usage")?.getattr("Usage")?.call0()?;
        for count in [10, 11, 12] {
            let row = usage(py, count)?;
            row.getattr("input_tokens_details")?
                .setattr("cached_tokens", 4)?;
            total.call_method1("add", (row,))?;
        }
        let quotes = mock(py, &kw!(py, "side_effect" => [0.125,f64::NAN,0.25]))?;
        let _q = replace(&sdk, "completion_cost", &quotes)?;
        let (_watch, spy) = monitor(&u, "terminal_stats")?;
        l.call_method(
            "record",
            (),
            Some(&kw!(py, "agent_id" => "a", "usage" => total, "model" => "demo")),
        )?;
        let requests = calls(&spy)?;
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with(b"prepare-usage\t"));
        for (i, call) in quotes.getattr("call_args_list")?.try_iter()?.enumerate() {
            let row = value(
                &call?
                    .getattr("kwargs")?
                    .get_item("completion_response")?
                    .get_item("usage")?,
            )?;
            assert_eq!(row["total_tokens"], 13 + i);
            assert_eq!(row["prompt_tokens_details"]["cached_tokens"], 4);
        }
        assert!(l.getattr("total_cost")?.eq(0.375)?);
        restart(py)?;
        assert_eq!(value(&l.call_method0("to_record")?)?["cost"], 0.375);
        assert!(quotes.getattr("call_count")?.eq(3)?);
        let _none = fixed(&u, "pricing_models", PyTuple::empty(py).as_any())?;
        spy.call_method0("reset_mock")?;
        let other = ledger(py)?;
        for _ in 0..3 {
            tokens(&other, "a", 10, "unknown")?;
            tokens(&other, "b", 10, "other")?;
        }
        assert_eq!(calls(&spy)?.len(), 2);
        let snapshot = value(&other.call_method0("to_record")?)?;
        assert_eq!(snapshot["agents"][0]["requests"], 3);
        assert_eq!(snapshot["agents"][1]["requests"], 3);
        assert!(quotes.getattr("call_count")?.eq(3)?);
        Ok(())
    })
}

#[test]
fn saves_are_throttled_and_retried_without_dropping_usage() {
    host(|py, dir| {
        let s = state(py, dir)?;
        let empty = py.import("agents.usage")?.getattr("Usage")?.call0()?;
        s.call_method(
            "record_sdk_usage",
            (),
            Some(&kw!(py, "agent_id" => "agent", "usage" => empty)),
        )?;
        assert!(s.getattr("_pending_usage_save")?.is_none());
        assert!(!dir.join("run.json").exists());
        let (_guard, spy) = monitor(&s, "_write_artifacts_now")?;
        for _ in 0..50 {
            sdk_update(&s)?;
        }
        spy.call_method0("assert_called_once")?;
        assert_eq!(file(dir, "run.json")["llm_usage"]["requests"], 1);
        assert_eq!(
            value(&s.call_method0("get_total_llm_usage")?)?["requests"],
            50
        );
        let u = py.import("strix.report.usage")?;
        for kind in ["OSError", "ValueError"] {
            let failed = mock(
                py,
                &kw!(py, "side_effect" => py.import("builtins")?.getattr(kind)?),
            )?;
            let _failure = replace(&u, "terminal_stats", &failed)?;
            sdk_update(&s)?;
            assert!(failed.getattr("call_count")?.eq(2)?);
        }
        assert_eq!(
            value(&s.call_method0("get_total_llm_usage")?)?["requests"],
            52
        );
        s.call_method0("cleanup")?;
        assert_eq!(file(dir, "run.json")["llm_usage"]["requests"], 52);
        Ok(())
    })
}

#[test]
fn one_loop_timer_is_armed_and_cancelled_on_immediate_save() {
    host(|py, dir| {
        let s = state(py, dir)?;
        let event_loop = py.import("asyncio")?.call_method0("new_event_loop")?;
        let (_guard, spy) = monitor(&event_loop, "call_later")?;
        let start = py.import("functools")?.getattr("partial")?.call(
            (&s.getattr("record_sdk_usage")?,),
            Some(&kw!(py, "agent_id" => "a", "usage" => usage(py,10)?)),
        )?;
        for _ in 0..20 {
            event_loop.call_method1("call_soon", (&start,))?;
        }
        event_loop.call_method1("call_soon", (event_loop.getattr("stop")?,))?;
        event_loop.call_method0("run_forever")?;
        spy.call_method0("assert_called_once")?;
        let timer = s.getattr("_pending_usage_save")?.get_item(1)?;
        assert!(
            spy.getattr("call_args")?
                .getattr("args")?
                .get_item(0)?
                .extract::<f64>()?
                > 0.0
        );
        assert_eq!(file(dir, "run.json")["llm_usage"]["requests"], 1);
        // Invoke the scheduled callback without sleeping for the throttle period.
        spy.getattr("call_args")?
            .getattr("args")?
            .get_item(1)?
            .call0()?;
        assert!(timer.call_method0("cancelled")?.is_truthy()?);
        assert_eq!(file(dir, "run.json")["llm_usage"]["requests"], 20);
        event_loop.call_method1("call_soon", (start,))?;
        event_loop.call_method1("call_soon", (event_loop.getattr("stop")?,))?;
        event_loop.call_method0("run_forever")?;
        assert!(!s.getattr("_pending_usage_save")?.is_none());
        event_loop.call_method0("close")?;
        s.setattr("_last_publication", py.None())?;
        sdk_update(&s)?;
        assert_eq!(file(dir, "run.json")["llm_usage"]["requests"], 22);
        Ok(())
    })
}

#[test]
fn preparation_retries_once_before_any_quote_or_journal_change() {
    host(|py, _| {
        let u = py.import("strix.report.usage")?;
        let _models = fixed(&u, "pricing_models", &obj(py, json!(["local/demo"]))?)?;
        let quote = mock(py, &kw!(py, "return_value" => 0.25))?;
        let _quote = replace(&u, "sdk_quote", &quote)?;
        let l = ledger(py)?;
        {
            let _bad = fixed(
                &u,
                "terminal_stats",
                PyBytes::new(py, b"[-1,[]]\t{}").as_any(),
            )?;
            assert!(tokens(&l, "a", 10, "test").is_err());
            quote.call_method0("assert_not_called")?;
            assert_eq!(l.getattr("_journal")?.len()?, 0);
        }
        let sdk = py.import("unittest.mock")?;
        let effects = PyList::new(
            py,
            [
                py.get_type::<pyo3::exceptions::PyOSError>().into_any(),
                sdk.getattr("DEFAULT")?,
            ],
        )?;
        let retry = mock(
            py,
            &kw!(py, "wraps" => u.getattr("terminal_stats")?, "side_effect" => &effects),
        )?;
        let _guard = replace(&u, "terminal_stats", &retry)?;
        tokens(&l, "a", 10, "test")?;
        let requests = calls(&retry)?;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        quote.call_method0("assert_called_once")?;
        assert!(l.getattr("total_cost")?.eq(0.25)?);
        Ok(())
    })
}
