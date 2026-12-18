use super::*;

fn query(
    worker: &mut Worker,
    id: &str,
    offset: usize,
    events: &[Value],
    mode: &str,
) -> Result<Value> {
    let mut input = json!({"id":id,"mode":mode,"offset":offset,"subscription":false}).to_string();
    input.push('\t');
    input.push_str(
        &events
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\t"),
    );
    let mut output = Vec::new();
    worker.reply(&input, &mut output)?;
    if output == b"replay" {
        return Ok(json!("replay"));
    }
    Ok(serde_json::from_slice(&output)?)
}

fn add(id: &str) -> Value {
    json!({"kind":"add","id":id,"name":"Reviewer","model":"model","estimate":0.2,
        "usage":{"requests":1,"input_tokens":1000,"output_tokens":200,"total_tokens":1200,
        "input_tokens_details":[{"cached_tokens":250,"cache_write_tokens":140}],
        "output_tokens_details":[{"reasoning_tokens":100}]}})
}

#[test]
fn sdk_totals_and_request_details_survive_restore() -> Result<()> {
    let mut worker = Worker::default();
    let mut nested = add("a");
    nested["usage"]["request_usage_entries"] = json!([
        {"input_tokens":400,"total_tokens":400,"input_tokens_details":{"cached_tokens":210}},
        {"input_tokens":600,"output_tokens":200,"total_tokens":800,"output_tokens_details":{"reasoning_tokens":100}}
    ]);
    nested["usage"]["requests"] = json!(2);
    let record = query(&mut worker, "first", 0, &[add("b"), nested], "record")?;
    assert_eq!(record["requests"], 3);
    assert_eq!(record["agents"][0]["agent_id"], "a");
    assert_eq!(record["agents"][1]["agent_name"], "Reviewer");
    assert_eq!(record["total_tokens"], 2400);
    assert_eq!(
        record["input_tokens_details"],
        json!([{"cached_tokens":500,"cache_write_tokens":280}])
    );
    assert_eq!(
        record["output_tokens_details"],
        json!([{"reasoning_tokens":200}])
    );
    assert_eq!(
        record["request_usage_entries"][0]["input_tokens_details"]["cache_write_tokens"],
        140
    );
    assert_eq!(
        record["request_usage_entries"][1]["input_tokens_details"]["cached_tokens"],
        210
    );
    assert_eq!(
        record["request_usage_entries"][2]["output_tokens_details"]["reasoning_tokens"],
        100
    );
    assert_eq!(record["cost"], 0.4);
    let (checkpoint, restored) = import(&mut worker, &record)?;
    assert_eq!(
        query(&mut Worker::default(), "second", 0, &[checkpoint], "record")?,
        record
    );
    assert_eq!(restored, record);
    Ok(())
}

#[test]
fn lost_reply_and_interleaved_ledgers_require_replay() -> Result<()> {
    let mut worker = Worker::default();
    let first = add("a");
    let bill = json!({"kind":"observed","cost":1.5});
    query(&mut worker, "a", 0, std::slice::from_ref(&first), "cost")?;
    assert_eq!(
        query(&mut worker, "a", 1, std::slice::from_ref(&bill), "cost")?,
        1.5
    );
    assert_eq!(
        query(&mut worker, "a", 1, std::slice::from_ref(&bill), "cost")?,
        "replay"
    );
    query(&mut worker, "b", 0, &[add("b")], "cost")?;
    assert_eq!(query(&mut worker, "a", 2, &[], "record")?, "replay");
    let saved = query(&mut worker, "a", 0, &[first, bill], "record")?;
    assert_eq!(saved["observed_cost"], 1.5);
    assert_eq!(saved["requests"], 1);
    assert_eq!(saved["agents"][0]["agent_id"], "a");
    Ok(())
}

#[test]
fn resume_legacy_amounts_and_provider_records() -> Result<()> {
    let mut record = json!({"providers":{"p":{"requests":"3","cost":"0.21"}},"cost":"1.25","observed_cost":0,
        "agents":[null,{"agent_id":" "},{"agent_id":" a ","model":"m","cost":1.2,"priced":true},
            {"agent_id":"b","estimated_cost":0.4,"cost":2.1},{"agent_id":"c","cost":2.3}]});
    let ledger = Ledger::load(record.clone(), &[2].into());
    assert_eq!(ledger.providers.totals["p"].requests, 3);
    assert_eq!(ledger.providers.totals["p"].missed_tokens, 0);
    assert_eq!(ledger.agents.len(), 3);
    assert_eq!(ledger.agents["a"].estimate, 1.2);
    assert_eq!(ledger.agents["b"].estimate, 0.4);
    assert_eq!(ledger.agents["c"].estimate, 0.0);
    assert_eq!(ledger.observed, Some(0.0));
    record["providers"]["p"]["cost"] = json!("bad");
    record["observed_cost"] = Value::Null;
    let mut ledger = Ledger::load(record, &Default::default());
    assert!(ledger.providers.totals.is_empty());
    assert_eq!(ledger.agents["c"].estimate, 2.3);
    assert_eq!(ledger.observed, None);
    ledger.apply(Event::Observed { cost: 0.5 })?;
    assert_eq!(ledger.observed, Some(1.75));
    Ok(())
}

#[test]
fn telemetry_subtracts_baselines_and_omits_idle_providers() -> Result<()> {
    let mut ledger = Ledger::load(
        json!({"requests":12,"input_tokens":15,"providers":{"p":{"requests":4,"cached_tokens":12},"idle":{"requests":1}}}),
        &Default::default(),
    );
    ledger.baseline = json!({"requests":10,"cost":3,"providers":{"p":{"requests":2,"cached_tokens":20},"idle":{"requests":1}}});
    let delta = ledger.delta(2.5, None);
    assert_eq!(delta["usage"]["requests"], 2.0);
    assert_eq!(delta["usage"]["cost"], 0.0);
    assert_eq!(delta["providers"]["p"]["requests"], 2.0);
    assert_eq!(delta["providers"]["p"]["cached_tokens"], 0.0);
    assert!(delta["providers"].get("idle").is_none());
    Ok(())
}

#[test]
fn failed_update_invalidates_cached_state() -> Result<()> {
    let mut worker = Worker::default();
    query(&mut worker, "a", 0, &[add("a")], "record")?;
    let mut bad = add("a");
    bad["usage"]["input_tokens"] = json!(u64::MAX);
    assert!(query(&mut worker, "a", 1, &[bad], "cost").is_err());
    assert_eq!(query(&mut worker, "a", 1, &[], "record")?, "replay");
    assert_eq!(
        query(&mut worker, "a", 0, &[add("a")], "record")?["requests"],
        1
    );
    Ok(())
}

#[test]
fn resumed_process_checkpoint_survives_worker_replay() -> Result<()> {
    let mut worker = Worker::default();
    let (checkpoint, _) = import(
        &mut worker,
        &json!({"requests":10,"input_tokens":1000,"cost":1.25,"observed_cost":1.25,"providers":{"idle":{"requests":2}}}),
    )?;
    let events = [
        checkpoint,
        add("reviewer"),
        json!({"kind":"observed","cost":0.75}),
    ];
    let initial = query(&mut worker, "run", 1, &[], "delta")?;
    assert_eq!(initial["usage"]["requests"], 0.0);
    assert_eq!(initial["providers"], json!({}));
    let delta = query(&mut worker, "run", 1, &events[1..], "delta")?;
    assert_eq!(delta["usage"]["requests"], 1.0);
    assert_eq!(delta["usage"]["input_tokens"], 1000.0);
    assert_eq!(delta["usage"]["cost"], 0.75);
    assert_eq!(
        query(&mut Worker::default(), "run", 0, &events, "delta")?,
        delta
    );
    Ok(())
}

fn import(worker: &mut Worker, record: &Value) -> Result<(Value, Value)> {
    let header = json!({"id":"run","offset":0,"mode":"import","subscription":false});
    let mut out = Vec::new();
    worker.reply(&format!("{header}\t{record}"), &mut out)?;
    let mut parts = out.split(|&b| b == b'\t');
    assert_eq!(parts.next().unwrap(), b"ready");
    let event = serde_json::from_slice(parts.next().unwrap())?;
    let doc = match parts.next().unwrap() {
        b"same" => record.clone(),
        data => serde_json::from_slice(data)?,
    };
    assert!(parts.next().is_none());
    Ok((event, doc))
}

#[test]
fn import_discards_unrecognized_fields_and_compacts_history() -> Result<()> {
    let mut worker = Worker::default();
    let entry = json!({"input_tokens":10,"input_tokens_details":{"cached_tokens":3,"annotation":"private"},"output_tokens":4,"total_tokens":14,"output_tokens_details":{"reasoning_tokens":1}});
    let saved = json!({"requests":100,"private":"private","request_usage_entries":vec![entry;100],
        "providers":{"test":{"requests":2,"token":"private"}}});
    let (checkpoint, doc) = import(&mut worker, &saved)?;
    assert!(!checkpoint.to_string().contains("private"));
    assert!(checkpoint.to_string().len() < saved.to_string().len() / 3);
    assert_eq!(
        doc["request_usage_entries"][99]["output_tokens_details"]["reasoning_tokens"],
        1
    );
    assert_eq!(
        query(&mut Worker::default(), "run", 0, &[checkpoint], "record")?,
        doc
    );
    Ok(())
}

#[test]
fn legacy_pricing_uses_only_positive_sdk_quotes() -> Result<()> {
    let mut worker = Worker::default();
    let record = json!({"observed_cost":1,"agents":[null,{"agent_id":"a","model":"m","cost":1,"priced":true,"input_tokens":"13","extra":"private"},
        {"agent_id":"b","model":"m","estimated_cost":0.5,"cost":2}]});
    let mut header = json!({"mode":"import","id":"run","offset":0,"subscription":false});
    let mut out = Vec::new();
    worker.reply(&format!("{header}\t{record}"), &mut out)?;
    let quotes: Value = serde_json::from_slice(out.strip_prefix(b"price\t").unwrap())?;
    assert_eq!(quotes[0][0], "m");
    assert_eq!(quotes[0][1][0]["total_tokens"], 13);
    assert_eq!(quotes.as_array().unwrap().len(), 1);
    assert!(!quotes.to_string().contains("private"));
    for (prices, expected) in [
        (json!([null]), 0.0),
        (json!([-1]), 0.0),
        (json!([0]), 0.0),
        (json!([0.031]), 1.0),
    ] {
        out.clear();
        header["quotes"] = prices;
        worker.reply(&format!("{header}\t{record}"), &mut out)?;
        let doc: Value = serde_json::from_slice(out.rsplit(|&b| b == b'\t').next().unwrap())?;
        assert_eq!(doc["agents"][0]["estimated_cost"], expected);
    }
    header["quotes"] = json!([1, 2]);
    assert!(worker
        .reply(&format!("{header}\t{record}"), Vec::new())
        .is_err());
    Ok(())
}

#[test]
fn unchanged_canonical_record_does_not_cross_pipe_twice() -> Result<()> {
    let mut worker = Worker::default();
    let mut raw = Vec::new();
    let head = json!({"id":"a","mode":"record","offset":0,"subscription":false});
    worker.reply(&format!("{head}\t{}", add("a")), &mut raw)?;
    let doc = String::from_utf8(raw)?;
    let mut reply = Vec::new();
    let mut config = json!({"id":"b","mode":"import","offset":0,"subscription":false});
    worker.reply(&format!("{config}\t{doc}"), &mut reply)?;
    assert!(reply.ends_with(b"\tsame"));
    reply.clear();
    config["subscription"] = json!(true);
    worker.reply(&format!("{config}\t{doc}"), &mut reply)?;
    let changed: Value = serde_json::from_slice(reply.rsplit(|&b| b == b'\t').next().unwrap())?;
    assert_eq!(changed["cost"], 0.0);
    Ok(())
}

#[test]
fn typed_import_preserves_history_by_identity_and_ignores_unknown_properties() -> Result<()> {
    let mut worker = Worker::default();
    let mut doc = query(&mut worker, "one", 0, &[add("a"), add("b")], "record")?;
    doc["agents"].as_array_mut().unwrap().reverse();
    doc["agents"][0]["agent_id"] = json!(" b ");
    doc["agents"][0]["request_usage_entries"][0]["input_tokens"] = json!(73);
    doc["agents"][0]["request_usage_entries"][0]["private"] = json!("secret");
    doc["agents"][1]["request_usage_entries"][0]["input_tokens"] = json!(17);
    let (event, imported) = import(&mut worker, &doc)?;
    assert!(!event.to_string().contains("secret"));
    assert_eq!(imported["agents"][0]["agent_id"], "a");
    assert_eq!(
        imported["agents"][0]["request_usage_entries"][0]["input_tokens"],
        17
    );
    assert_eq!(
        imported["agents"][1]["request_usage_entries"][0]["input_tokens"],
        73
    );
    assert_eq!(
        query(&mut Worker::default(), "replay", 0, &[event], "record")?,
        imported
    );
    // A history with string counters still uses the legacy decoder.
    doc["agents"][0]["request_usage_entries"][0]["input_tokens"] = json!("73");
    let (_, legacy) = import(&mut worker, &doc)?;
    assert_eq!(legacy, imported);
    Ok(())
}

#[test]
fn restored_model_shares_match_continuous_accounting() -> Result<()> {
    let mut original = Worker::default();
    let mut resumed = Worker::default();
    let priced = |id: &str, model: &str, amount: f64, tokens: u64| {
        json!({
            "kind":"add","id":id,"model":model,"estimate":amount,
            "usage":{"requests":1,"input_tokens":tokens,"total_tokens":tokens}
        })
    };
    let initial = [
        priced("low", "openai/cheap", 0.1, 1000),
        priced("high", "openai/pricey", 0.9, 1000),
        json!({"kind":"observed","cost":2.0}),
    ];
    let saved = query(&mut original, "run", 0, &initial, "record")?;
    let (_, restored) = import(&mut resumed, &saved)?;
    assert_eq!(restored, saved);
    let added = [
        priced("low", "openai/cheap", 0.8, 8000),
        json!({"kind":"observed","cost":1.6}),
    ];
    let updated = query(&mut resumed, "run", 1, &added, "record")?;
    assert_eq!(updated, query(&mut original, "run", 3, &added, "record")?);
    assert_eq!(updated["cost"], 3.6);
    for row in updated["agents"].as_array().unwrap() {
        assert_eq!(row["cost"], 1.8);
    }
    Ok(())
}

#[test]
fn legacy_estimates_without_observations_use_saved_cost_shares() -> Result<()> {
    let mut worker = Worker::default();
    let mut saved = json!({"cost":1.0,"agents":[
        {"agent_id":"low","model":"openai/cheap","cost":0.1,"input_tokens":1000},
        {"agent_id":"high","model":"openai/pricey","cost":0.9,"input_tokens":1000}
    ]});
    let (_, legacy) = import(&mut worker, &saved)?;
    for row in saved["agents"].as_array_mut().unwrap() {
        row["estimated_cost"] = row["cost"].clone();
    }
    let (_, modern) = import(&mut worker, &saved)?;
    assert_eq!(legacy, modern);
    assert_eq!(legacy["agents"][0]["cost"], 0.9);
    assert_eq!(legacy["agents"][1]["cost"], 0.1);
    Ok(())
}

#[test]
fn process_time_uses_only_current_clock_samples() -> Result<()> {
    let mut worker = Worker::default();
    for (clock, expected) in [
        (json!(null), 0.0),
        (json!([1000, 999]), 0.0),
        (json!([u64::MAX - 1_250_000_000, u64::MAX]), 1.25),
        (json!([123, 500_000_123]), 0.5),
    ] {
        let header =
            json!({"mode":"delta","id":"clock","offset":0,"subscription":false,"clock_ns":clock});
        let mut out = Vec::new();
        worker.reply(&format!("{header}\t"), &mut out)?;
        let result: Value = serde_json::from_slice(&out)?;
        assert_eq!(result["duration_seconds"], expected);
        assert!(result.get("clock_ns").is_none());
    }
    Ok(())
}

#[test]
fn legacy_prices_project_request_counters_without_reserializing_private_fields() -> Result<()> {
    let record = json!({"observed_cost":3,"agents":[
        {"model":"missing-id","cost":2,"input_tokens":100},
        {"agent_id":"blank","model":"unused","cost":1,"input_tokens":0},
        {"agent_id":"a","model":"model","cost":2,"input_tokens":999,
         "request_usage_entries":[{"input_tokens":"25","output_tokens":5,
             "input_tokens_details":{"cached_tokens":10,"private_tokens":444},
             "output_tokens_details":{"reasoning_tokens":2}}]}]});
    let header = json!({"mode":"import","id":"run","offset":0,"subscription":false});
    let mut worker = Worker::default();
    let mut output = Vec::new();
    worker.reply(&format!("{header}\t{record}"), &mut output)?;
    let quotes: Value = serde_json::from_slice(output.strip_prefix(b"price\t").unwrap())?;
    assert_eq!(
        quotes,
        json!([["model",[{"prompt_tokens":25,"completion_tokens":5,"total_tokens":30,
        "prompt_tokens_details":{"cached_tokens":10,"cache_write_tokens":0},
        "completion_tokens_details":{"reasoning_tokens":2}}]]])
    );
    Ok(())
}

#[test]
fn prepared_and_buffered_receipts_replay_identically() -> Result<()> {
    let mut raw = add("");
    raw["usage"]["private"] = json!("discard");
    let input = json!({"id":raw["id"],"name":raw["name"],"model":raw["model"],
        "usage":raw["usage"],"priced":false,"now_ns":17,"publication":[1,2]});
    let plan = serde_json::to_value(estimate::prepare(&input.to_string())?)?;
    let compact = json!([plan[2], [0.2]]);
    assert_eq!(
        compact[0][0]["entries"],
        json!([[1000, 200, 1200, 250, 140, 100]])
    );
    for field in ["private", "now_ns", "publication", "request_usage_entries"] {
        assert!(!compact.to_string().contains(field));
    }
    let mut worker = Worker::default();
    let expected = query(&mut worker, "first", 0, &[raw], "record")?;
    assert_eq!(expected["agents"][0]["agent_id"], "unknown");
    let empty = json!({"kind":"add","id":"empty","estimate":[],"usage":{"requests":0}});
    assert_eq!(
        query(
            &mut Worker::default(),
            "second",
            0,
            &[empty, compact],
            "record"
        )?,
        expected
    );
    Ok(())
}

#[test]
fn compacted_history_keeps_original_baseline_prices_and_provider_cache() -> Result<()> {
    let mut worker = Worker::default();
    let (original, _) = import(
        &mut worker,
        &json!({
            "requests":4,"cost":1.5,"observed_cost":1.5,
            "providers":{"upstream":{"requests":5,"cost":0.75}}
        }),
    )?;
    let header = json!({"id":"run","offset":1,"subscription":false,"mode":"delta"});
    let provider = json!({"kind":"provider","agent":"a","provider":"upstream","input":1024,
        "cached":100,"block":128,"cost":0.01});
    let mut updates = format!("{header}\t{}", add("a"));
    for _ in 0..2200 {
        updates.push_str("\t{\"kind\":\"observed\",\"cost\":0.125}");
    }
    updates.push_str(&format!("\t{provider}"));
    let mut out = Vec::new();
    worker.reply(&updates, &mut out)?;
    let text = String::from_utf8(out)?;
    let mut fields = text.split('\t');
    assert_eq!(fields.next(), Some("compact"));
    let id = fields.next().unwrap();
    let event = fields.next().unwrap();
    let delta: Value = serde_json::from_str(fields.next().unwrap())?;
    assert_eq!(delta["usage"]["requests"], 1.0);
    assert_eq!(delta["usage"]["cost"], 275.0);
    assert_eq!(delta["providers"]["upstream"]["requests"], 1.0);
    assert!(event.len() < updates.len() / 10);
    assert_ne!(id, "run");
    assert_eq!(worker.offset, 1);
    // The previous cursor also had offset one. Loss of this reply must
    // require replay instead of applying the same charges a second time.
    assert_eq!(query(&mut worker, "run", 1, &[], "cost")?, "replay");
    let mut restarted = Worker::default();
    assert_eq!(
        query(
            &mut restarted,
            id,
            0,
            &[serde_json::from_str(event)?],
            "delta"
        )?,
        delta
    );
    let expected = query(
        &mut worker,
        id,
        1,
        std::slice::from_ref(&provider),
        "record",
    )?;
    let actual = query(&mut restarted, id, 1, &[provider], "record")?;
    assert_eq!(actual, expected);
    assert_eq!(actual["providers"]["upstream"]["missed_tokens"], 924);
    assert_eq!(actual["observed_cost"], 276.5);
    assert_eq!(actual["agents"][0]["estimated_cost"], 0.2);
    assert!(query(&mut restarted, id, 2, &[original], "record").is_err());
    Ok(())
}

#[test]
fn opaque_sdk_history_can_be_replayed_without_host_json_conversion() -> Result<()> {
    let raw = add("a");
    let mut frame = Vec::new();
    let input = json!({"id":raw["id"],"name":raw["name"],"model":raw["model"],
        "usage":raw["usage"],"priced":true});
    estimate::write_plan(&input.to_string(), &mut frame)?;
    let frame = String::from_utf8(frame)?;
    let (pricing, receipt) = frame.split_once('\t').unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(pricing)?[1][0]["total_tokens"],
        1200
    );
    let header = json!({"id":"cold","offset":0,"mode":"record","subscription":false});
    let mut out = Vec::new();
    Worker::default().reply(&format!("{header}\t[{receipt},[0.2]]"), &mut out)?;
    let expected = query(&mut Worker::default(), "first", 0, &[raw], "record")?;
    assert_eq!(serde_json::from_slice::<Value>(&out)?, expected);
    Ok(())
}

#[test]
fn legacy_quote_groups_bind_to_models_and_distinct_counters() -> Result<()> {
    let one = json!({"input_tokens":30,"output_tokens":2});
    let two =
        json!({"input_tokens":30,"output_tokens":2,"input_tokens_details":{"cached_tokens":5}});
    let saved = json!({"observed_cost":10,"agents":[
        {"agent_id":"a","cost":1,"model":"first","request_usage_entries":[one,one]},
        {"agent_id":"b","cost":2,"model":"second","request_usage_entries":[one]},
        {"agent_id":"c","cost":3,"model":"first","request_usage_entries":[one]},
        {"agent_id":"d","cost":4,"model":"first","request_usage_entries":[two,one,two]}
    ]});
    let mut header = json!({"id":"saved","mode":"import","offset":0,"subscription":false});
    let mut out = Vec::new();
    let mut worker = Worker::default();
    worker.reply(&format!("{header}\t{saved}"), &mut out)?;
    let prices: Value = serde_json::from_slice(out.strip_prefix(b"price\t").unwrap())?;
    assert_eq!(prices.as_array().unwrap().len(), 3);
    assert_eq!(prices[0][0], "first");
    assert_eq!(prices[0][1].as_array().unwrap().len(), 1);
    assert_eq!(prices[0][1][0]["total_tokens"], 32);
    assert_eq!(prices[1][0], "second");
    assert_eq!(prices[2][1].as_array().unwrap().len(), 2);
    assert_eq!(prices[2][1][0]["prompt_tokens_details"]["cached_tokens"], 5);
    for invalid in [json!([]), json!([1, 2]), json!([1, 2, 3, 4])] {
        header["quotes"] = invalid;
        assert!(worker
            .reply(&format!("{header}\t{saved}"), Vec::new())
            .is_err());
    }
    header["quotes"] = json!([0.03, null, null]);
    out.clear();
    worker.reply(&format!("{header}\t{saved}"), &mut out)?;
    let doc: Value = serde_json::from_slice(out.rsplit(|b| *b == b'\t').next().unwrap())?;
    let estimates: Vec<_> = doc["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["estimated_cost"].as_f64().unwrap())
        .collect();
    assert_eq!(estimates, [1.0, 0.0, 3.0, 0.0]);
    Ok(())
}

#[test]
fn manual_rate_selection_distinguishes_missing_and_explicit_zero() -> Result<()> {
    let mut header =
        json!({"mode":"record","id":"rates","offset":0,"model":"  model  ","subscription":false});
    for (rates, expected) in [
        (json!([null, null, null]), 0.2),
        (json!([0, null, null]), 0.0),
        (json!([1000, null, null]), 1.0),
    ] {
        header["rates"] = rates;
        let mut data = Vec::new();
        Worker::default().reply(&format!("{header}\t{}", add("a")), &mut data)?;
        let doc: Value = serde_json::from_slice(&data)?;
        assert_eq!(doc["cost"], expected);
    }
    Ok(())
}

#[test]
fn sdk_estimates_use_observed_charges_and_continue_after_import() -> Result<()> {
    let mut event = add("a");
    event["estimate"] = json!([]);
    let mut worker = Worker::default();
    assert_eq!(query(&mut worker, "run", 0, &[event.clone()], "cost")?, 0.0);
    event["estimate"] = json!([0.42]);
    let observed = json!({"kind":"observed","cost":0.17});
    assert_eq!(
        query(&mut worker, "run", 0, &[event.clone(), observed], "cost")?,
        0.17
    );
    import(&mut worker, &json!({"cost":0.42}))?;
    event["estimate"] = json!([0.17]);
    assert_eq!(query(&mut worker, "run", 1, &[event], "cost")?, 0.59);
    Ok(())
}

#[test]
fn configured_rates_override_saved_and_observed_amounts_only_for_matching_models() -> Result<()> {
    let mut worker = Worker::default();
    let mut header = json!({"mode":"record","id":"run","offset":0,"subscription":false,
        "model":"gateway/unpriced-model","rates":[2,8,null]});
    let mut first = add("a");
    first["model"] = header["model"].clone();
    first["estimate"] = json!([]);
    let observed = json!({"kind":"observed","cost":0.17});
    let mut out = Vec::new();
    worker.reply(&format!("{header}\t{first}\t{observed}"), &mut out)?;
    let mut doc: Value = serde_json::from_slice(&out)?;
    assert_eq!(doc["cost"], 0.0036);
    assert_eq!(doc["agents"][0]["cost"], 0.0036);
    let mut other = add("b");
    other["estimate"] = json!([0.42]);
    header["offset"] = json!(2);
    out.clear();
    worker.reply(&format!("{header}\t{other}"), &mut out)?;
    let mixed: Value = serde_json::from_slice(&out)?;
    assert_eq!(mixed["cost"], 0.4236);
    assert_eq!(mixed["agents"][0]["cost"], 0.0036);
    assert_eq!(mixed["agents"][1]["cost"], 0.42);
    doc["cost"] = json!(42.0);
    doc["agents"][0]["cost"] = json!(42.0);
    header["offset"] = json!(0);
    header["mode"] = json!("import");
    out.clear();
    worker.reply(&format!("{header}\t{doc}"), &mut out)?;
    let updated: Value = serde_json::from_slice(out.rsplit(|b| *b == b'\t').next().unwrap())?;
    assert_eq!(updated["cost"], 0.0036);
    Ok(())
}

#[test]
fn subscription_keeps_tokens_even_with_manual_rates_and_observed_charges() -> Result<()> {
    let mut worker = Worker::default();
    let header = json!({"id":"run","mode":"record","subscription":true,"offset":0,
        "model":"model","rates":[10,null,null]});
    let observed = json!({"kind":"observed","cost":4.2});
    let mut out = Vec::new();
    worker.reply(&format!("{header}\t{}\t{observed}", add("a")), &mut out)?;
    let doc: Value = serde_json::from_slice(&out)?;
    assert_eq!(doc["cost"], 0.0);
    assert_eq!(doc["total_tokens"], 1200);
    assert_eq!(doc["input_tokens"], 1000);
    assert_eq!(doc["output_tokens"], 200);
    assert_eq!(doc["agents"][0]["cost"], 0.0);
    Ok(())
}

#[test]
fn replay_preserves_import_cost_boundary_and_uses_only_current_process_clock() -> Result<()> {
    let mut worker = Worker::default();
    let saved = json!({"cost":0.1,"input_tokens":1000,"agents":[
        {"agent_id":"a","model":"cheap","input_tokens":1000,"estimated_cost":0.1,"cost":0.1}
    ]});
    let (checkpoint, record) = import(&mut worker, &saved)?;
    assert_eq!(record["cost"], 0.1);
    assert!(!checkpoint.to_string().contains("clock_ns"));
    for (end, seconds) in [(2_250_000_000u64, 1.25), (4_500_000_000, 3.5)] {
        let header = json!({"id":"run","mode":"delta","offset":0,"model":"cheap","rates":[200,null,null],
            "subscription":false,"clock_ns":[1_000_000_000,end]});
        let mut out = Vec::new();
        let mut restarted = Worker::default();
        restarted.reply(&format!("{header}\t{checkpoint}"), &mut out)?;
        let delta: Value = serde_json::from_slice(&out)?;
        assert_eq!(delta["duration_seconds"], seconds);
        assert_eq!(delta["usage"]["cost"], 0.1);
        assert_eq!(query(&mut restarted, "run", 1, &[], "record")?, record);
    }
    Ok(())
}

#[test]
fn provider_cache_context_survives_the_batch_boundary_and_worker_handoff() -> Result<()> {
    let mut worker = Worker::default();
    let events: Vec<_> = (0..128)
        .map(|i| {
            json!({"kind":"provider","provider":"first",
        "agent":i.to_string(),"input":1000,"cached":0,"block":128,"cost":0.001})
        })
        .collect();
    query(&mut worker, "run", 0, &events, "cost")?;
    let next = json!({"kind":"provider","provider":"next","agent":"1","input":1200,
        "cached":100,"block":128,"cost":0.01});
    let saved = query(&mut worker, "run", 128, &[next], "record")?;
    let providers = &saved["providers"];
    assert_eq!(providers["first"]["requests"], 128);
    assert_eq!(providers["next"]["requests"], 1);
    assert_eq!(providers["next"]["missed_tokens"], 900);
    let (_, restored) = import(&mut Worker::default(), &saved)?;
    assert_eq!(restored["providers"], *providers);
    Ok(())
}

#[test]
fn unpriced_child_keeps_its_token_share_after_resume() -> Result<()> {
    let mut worker = Worker::default();
    let mut header = json!({"mode":"record","id":"mixed","offset":0,"subscription":false,
        "model":"main","rates":[1,1,null]});
    let charge = |cost: f64| json!({"kind":"observed","cost":cost});
    let usage = |id: &str, model: &str| {
        json!({"kind":"add","id":id,"model":model,"estimate":[],
        "usage":{"requests":1,"input_tokens":1000,"output_tokens":1000,"total_tokens":2000}})
    };
    let mut out = Vec::new();
    worker.reply(
        &format!(
            "{header}\t{}\t{}",
            usage("root", "main"),
            usage("child", "gateway/unpriced-model")
        ),
        &mut out,
    )?;
    let first: Value = serde_json::from_slice(&out)?;
    assert_eq!(first["cost"], 0.002);
    let record =
        |worker: &mut Worker, mut header: Value, offset: u64, cost: f64| -> Result<Value> {
            header["offset"] = json!(offset);
            let mut out = Vec::new();
            worker.reply(&format!("{header}\t{}", charge(cost)), &mut out)?;
            Ok(serde_json::from_slice(&out)?)
        };
    let saved = record(&mut worker, header.clone(), 2, 2.0)?;
    assert_eq!(saved["cost"], 1.002);
    let mut resumed = Worker::default();
    header["mode"] = json!("import");
    out.clear();
    resumed.reply(&format!("{header}\t{saved}"), &mut out)?;
    let data = out.rsplit(|&b| b == b'\t').next().unwrap();
    if data != b"same" {
        assert_eq!(serde_json::from_slice::<Value>(data)?, saved);
    }
    header["mode"] = json!("record");
    let continuous = record(&mut worker, header.clone(), 3, 4.0)?;
    assert_eq!(record(&mut resumed, header, 1, 4.0)?, continuous);
    assert_eq!(continuous["cost"], 3.002);
    let agents = continuous["agents"].as_array().unwrap();
    let child = agents.iter().find(|a| a["agent_id"] == "child").unwrap();
    assert_eq!(child["cost"], 3.0);
    Ok(())
}

#[test]
fn process_usage_excludes_every_imported_counter_and_charge() -> Result<()> {
    let event = |requests: u64, input: u64, output: u64| {
        json!({"kind":"add","id":"agent","model":"unknown","estimate":[],
        "usage":{"requests":requests,"input_tokens":input,"output_tokens":output,"total_tokens":input+output}})
    };
    let mut original = Worker::default();
    let saved = query(
        &mut original,
        "run",
        0,
        &[event(10, 1000, 200), json!({"kind":"observed","cost":1.25})],
        "record",
    )?;
    for resumed in [false, true] {
        let mut worker = Worker::default();
        if resumed {
            import(&mut worker, &saved)?;
        }
        let delta = query(
            &mut worker,
            "run",
            usize::from(resumed),
            &[event(3, 300, 50), json!({"kind":"observed","cost":0.75})],
            "delta",
        )?;
        for (key, expected) in [
            ("requests", 3.0),
            ("input_tokens", 300.0),
            ("output_tokens", 50.0),
            ("total_tokens", 350.0),
            ("cost", 0.75),
        ] {
            assert_eq!(
                delta["usage"][key].as_f64(),
                Some(expected),
                "{key}, resumed={resumed}"
            );
        }
    }
    Ok(())
}

#[test]
fn callback_events_replay_without_response_ids_or_subscription_charges() -> Result<()> {
    let mut events = String::new();
    for (i, cost) in [Some(0.002), Some(0.002), Some(0.5), None]
        .into_iter()
        .enumerate()
    {
        let row = json!({"action":"remember","id":"private-id","provider":"Together",
            "block":100,"agent":"agent\t1","subscription":i==2,
            "fields":{"input":1000,"cached":900,"cost":cost}});
        let mut reply = Vec::new();
        crate::usage::receipt::transition(&format!("{row}\t{{}}"), &mut reply)?;
        let (event, _) = std::str::from_utf8(&reply)?.split_once('\t').unwrap();
        assert!(!event.contains("private-id"));
        events.push('\t');
        events.push_str(event);
    }
    let request = json!({"id":"callbacks","mode":"record","offset":0,"subscription":false});
    for _ in 0..2 {
        let mut out = Vec::new();
        Worker::default().reply(&format!("{request}{events}"), &mut out)?;
        let record: Value = serde_json::from_slice(&out)?;
        assert_eq!(
            record["providers"]["Together"],
            json!({
                "requests":4,"input_tokens":4000,"cached_tokens":3600,"cost":0.004,
                "cache_misses":3,"missed_tokens":300
            })
        );
    }
    Ok(())
}
