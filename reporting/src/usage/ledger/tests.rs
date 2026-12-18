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
fn subscription_retains_usage_but_zeroes_charges() -> Result<()> {
    let mut worker = Worker::default();
    let header = json!({"id":"one","offset":0,"mode":"record","subscription":true});
    let mut out = Vec::new();
    worker.reply(&format!("{header}\t{}", add("a")), &mut out)?;
    let doc: Value = serde_json::from_slice(&out)?;
    assert_eq!(doc["cost"], 0.0);
    assert_eq!(doc["total_tokens"], 1200);
    assert_eq!(doc["input_tokens"], 1000);
    assert_eq!(doc["agents"][0]["cost"], 0.0);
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
fn legacy_pricing_uses_only_sdk_confirmed_indexes() -> Result<()> {
    let mut worker = Worker::default();
    let record = json!({"observed_cost":1,"agents":[null,{"agent_id":"a","model":"m","cost":1,"priced":true},
        {"agent_id":"b","model":"m","estimated_cost":0.5,"cost":2}]});
    let mut header = json!({"mode":"import","id":"run","offset":0,"subscription":false});
    let mut out = Vec::new();
    worker.reply(&format!("{header}\t{record}"), &mut out)?;
    assert_eq!(out, b"price\t[1]");
    for (indexes, expected) in [(json!([]), 0.0), (json!([1]), 1.0)] {
        out.clear();
        header["priced"] = indexes;
        worker.reply(&format!("{header}\t{record}"), &mut out)?;
        let doc: Value = serde_json::from_slice(out.rsplit(|&b| b == b'\t').next().unwrap())?;
        assert_eq!(doc["agents"][0]["estimated_cost"], expected);
    }
    header["priced"] = json!([2]);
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
