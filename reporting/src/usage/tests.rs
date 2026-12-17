use super::*;

fn agent(input: u64, estimate: f64) -> Agent {
    Agent {
        input,
        output: 0,
        cached: 0,
        total: 0,
        estimate,
        configured: false,
    }
}

fn snapshot(agents: Vec<Agent>, observed: Option<f64>) -> Snapshot {
    Snapshot {
        estimated: sum(agents.iter().map(|a| a.estimate)),
        observed,
        subscription: false,
        rates: None,
        agents,
    }
}

#[test]
fn observed_cost_uses_model_prices_for_equal_token_counts() -> Result<()> {
    let allocation = snapshot(vec![agent(1000, 0.1), agent(1000, 0.9)], Some(2.0)).allocate()?;
    assert_eq!(allocation.total, 2.0);
    assert_eq!(allocation.agents, [(0.2, 0.1), (1.8, 0.9)]);
    Ok(())
}

#[test]
fn estimates_are_preserved_without_an_observation() -> Result<()> {
    let allocation = snapshot(vec![agent(3000, 0.3), agent(1000, 0.9)], None).allocate()?;
    assert_eq!(allocation.total, 1.2);
    assert_eq!(allocation.agents, [(0.3, 0.3), (0.9, 0.9)]);
    Ok(())
}

#[test]
fn unpriced_agents_use_average_rate_of_priced_agents() -> Result<()> {
    let costs = snapshot(
        vec![agent(1000, 0.1), agent(1000, 0.9), agent(2000, 0.0)],
        Some(4.0),
    )
    .allocate()?;
    assert_eq!(costs.agents, [(0.2, 0.1), (1.8, 0.9), (2.0, 0.0)]);
    Ok(())
}

#[test]
fn unpriced_total_uses_tokens_including_output_fallback() -> Result<()> {
    let mut first = agent(3000, 0.0);
    first.total = 1000;
    let mut second = agent(2000, 0.0);
    second.output = 1000;
    let costs = snapshot(vec![first, second], Some(4.0)).allocate()?;
    assert_eq!(costs.agents, [(1.0, 0.0), (3.0, 0.0)]);
    let empty = snapshot(vec![agent(0, 0.0)], Some(2.0)).allocate()?;
    assert_eq!(empty.agents, [(0.0, 0.0)]);
    assert_eq!(empty.total, 2.0);
    Ok(())
}

#[test]
fn manual_rates_apply_only_to_matching_models() -> Result<()> {
    let mut configured = agent(1000, 0.0);
    configured.configured = true;
    configured.output = 200;
    let mut input = snapshot(
        vec![configured, agent(500, 0.42), agent(1700, 0.0)],
        Some(4.0),
    );
    input.rates = Some(Rates(Some(2.0), Some(8.0), None));
    let result = input.allocate()?;
    assert_eq!(result.total, 2.4236);
    assert_eq!(result.agents, [(0.0036, 0.0), (0.42, 0.42), (2.0, 0.0)]);
    Ok(())
}

#[test]
fn cached_tokens_fall_back_to_input_rate_and_never_exceed_input() {
    let mut row = agent(10, 0.0);
    row.output = 1;
    row.cached = 2;
    assert_eq!(
        row.manual_cost(&Rates(Some(5.0), Some(7.0), None)),
        0.000057
    );
    assert_eq!(
        row.manual_cost(&Rates(Some(5.0), Some(7.0), Some(0.0))),
        0.000047
    );
    row.cached = 20;
    assert_eq!(
        row.manual_cost(&Rates(Some(5.0), Some(7.0), Some(1.0))),
        0.000017
    );
}

#[test]
fn subscription_suppresses_costs_and_preserves_estimates() -> Result<()> {
    let mut row = agent(1000, 0.3);
    row.configured = true;
    let mut input = snapshot(vec![row], Some(4.0));
    input.rates = Some(Rates(Some(10.0), None, None));
    input.subscription = true;
    let allocation = input.allocate()?;
    assert_eq!(allocation.total, 0.0);
    assert_eq!(allocation.agents, [(0.0, 0.3)]);
    Ok(())
}

#[test]
fn provider_misses_exclude_partial_blocks_and_shrinking_prompts() -> Result<()> {
    let calls = [
        ("Z.AI", 1000, 0, "a"),
        ("Z.AI", 1200, 960, "a"),
        ("DeepInfra", 1500, 200, "a"),
        ("Z.AI", 800, 0, "b"),
        ("Z.AI", 600, 0, "a"),
    ]
    .into_iter()
    .map(|(name, input, cached, agent)| Call {
        provider: name.to_owned(),
        input,
        cached,
        agent: Some(agent.to_owned()),
        block: 128,
        cost: Some(0.001),
    })
    .collect();
    let tally = Providers {
        last: BTreeMap::new(),
        totals: BTreeMap::new(),
        calls,
    }
    .accumulate()?
    .totals;
    assert_eq!(tally["DeepInfra"].cache_misses, 1);
    assert_eq!(tally["DeepInfra"].missed_tokens, 1000);
    assert_eq!(tally["Z.AI"].cache_misses, 0);
    assert_eq!(tally["Z.AI"].requests, 4);
    assert_eq!(tally["Z.AI"].cost, 0.004);
    Ok(())
}

#[test]
fn decimal_rounding_and_per_agent_rounding_match_saved_records() {
    assert_eq!(rounded(-0.1), 0.0);
    assert_eq!(rounded(0.00000000005), 0.0000000001);
    assert_eq!(rounded(0.123456789012), 0.123456789);
}

#[test]
fn snapshot_carries_cache_context_across_batches_but_not_saved_runs() -> Result<()> {
    let call = json!({"provider":"Together","input":1000,"cached":900,"cost":0.002,"block":128,"agent":"a"});
    let first: Providers = serde_json::from_value(json!({"totals":{},"calls":[call]}))?;
    let mut next = serde_json::to_value(first.accumulate()?)?;
    assert!(next.get("calls").is_none());
    next["calls"] = json!([{"provider":"Together","input":500,"cached":0,"cost":0.001,"block":128},
        {"provider":"Other","input":1100,"cached":100,"block":128,"agent":"a"}]);
    let totals = serde_json::to_value(serde_json::from_value::<Providers>(next)?.accumulate()?)?;
    let restored = restore(json!({"providers":totals["totals"]}));
    assert_eq!(
        restored["providers"]["Together"],
        json!({"requests":2,"input_tokens":1500,"cached_tokens":900,
        "cost":0.003,"cache_misses":0,"missed_tokens":0})
    );
    assert_eq!(restored["providers"]["Other"]["missed_tokens"], 900);
    assert!(restored.get("last").is_none());
    Ok(())
}

#[test]
fn legacy_cost_and_provider_validation() {
    let mut record = json!({"providers":{"p":{"requests":"3","cost":"0.21"}},"cost":"1.25","observed_cost":0,
        "agents":[null,{"agent_id":" "},{"agent_id":" a ","model":"m","cost":1.2},
            {"agent_id":"b","estimated_cost":0.4,"cost":2.1}]});
    let output = restore(record.clone());
    assert_eq!(output["providers"]["p"]["requests"], 3);
    assert_eq!(output["providers"]["p"]["missed_tokens"], 0);
    assert_eq!(
        output["agents"][0],
        json!({"id":"a","metadata":{"model":"m"},"estimate":1.2,"index":2,"legacy":true})
    );
    assert_eq!(output["agents"][1]["estimate"], 0.4);
    assert_eq!(output["agents"][1]["legacy"], false);
    assert_eq!(output["cost"], 1.25);
    record["providers"]["p"]["cost"] = json!("bad");
    record["observed_cost"] = Value::Null;
    let output = restore(record);
    assert!(output["providers"].is_null());
    assert_eq!(output["agents"][0]["legacy"], false);
    assert!(output["observed"].is_null());
}
