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
    let restored = query(
        &mut worker,
        "second",
        0,
        &[json!({"kind":"restore","record":record})],
        "record",
    )?;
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
    let ledger = Ledger::load(record.clone());
    assert_eq!(ledger.providers.totals["p"].requests, 3);
    assert_eq!(ledger.providers.totals["p"].missed_tokens, 0);
    assert_eq!(ledger.agents.len(), 3);
    assert_eq!(ledger.agents["a"].estimate, 1.2);
    assert_eq!(ledger.agents["b"].estimate, 0.4);
    assert_eq!(ledger.agents["c"].estimate, 0.0);
    assert_eq!(ledger.observed, Some(0.0));
    record["providers"]["p"]["cost"] = json!("bad");
    record["observed_cost"] = Value::Null;
    let mut ledger = Ledger::load(record);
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
    );
    ledger.baseline = json!({"requests":10,"cost":3,"providers":{"p":{"requests":2,"cached_tokens":20},"idle":{"requests":1}}});
    let delta = ledger.delta(2.5);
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
    let events = [
        json!({"kind":"restore","record":{"requests":10,"input_tokens":1000,"cost":1.25,"observed_cost":1.25,"providers":{"idle":{"requests":2}}}}),
        json!({"kind":"checkpoint","cost":1.25}),
        add("reviewer"),
        json!({"kind":"observed","cost":0.75}),
    ];
    let initial = query(&mut worker, "run", 0, &events[..2], "delta")?;
    assert_eq!(initial["usage"]["requests"], 0.0);
    assert_eq!(initial["providers"], json!({}));
    let delta = query(&mut worker, "run", 2, &events[2..], "delta")?;
    assert_eq!(delta["usage"]["requests"], 1.0);
    assert_eq!(delta["usage"]["input_tokens"], 1000.0);
    assert_eq!(delta["usage"]["cost"], 0.75);
    assert_eq!(
        query(&mut Worker::default(), "run", 0, &events, "delta")?,
        delta
    );
    Ok(())
}
