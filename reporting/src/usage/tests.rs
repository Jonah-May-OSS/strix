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
        ("Z.AI", 1000, 0, 0),
        ("Z.AI", 1200, 960, 1000),
        ("DeepInfra", 1500, 200, 1200),
        ("Z.AI", 800, 0, 0),
        ("Z.AI", 600, 0, 1500),
    ]
    .into_iter()
    .map(|(name, input, cached, previous)| Call {
        provider: name.to_owned(),
        input,
        cached,
        previous: Some(previous),
        block: 128,
        cost: Some(0.001),
    })
    .collect();
    let tally = Providers {
        totals: BTreeMap::new(),
        calls,
    }
    .accumulate()?;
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
