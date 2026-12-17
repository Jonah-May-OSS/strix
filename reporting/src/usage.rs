//! Stateless usage accounting. The application retains SDK objects and the
//! committed provider totals, so a worker restart cannot reset a ledger.
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Rates(Option<f64>, Option<f64>, Option<f64>);

#[derive(Deserialize)]
struct Agent {
    input: u64,
    cached: u64,
    output: u64,
    total: u64,
    estimate: f64,
    configured: bool,
}

impl Agent {
    fn tokens(&self) -> f64 {
        if self.total == 0 {
            self.input as f64 + self.output as f64
        } else {
            self.total as f64
        }
    }

    fn manual_cost(&self, rates: &Rates) -> f64 {
        let Rates(input, output, cached) = *rates;
        let hits = self.cached.min(self.input);
        let cost = (self.input - hits) as f64 * input.unwrap_or_default()
            + hits as f64 * cached.or(input).unwrap_or_default()
            + self.output as f64 * output.unwrap_or_default();
        rounded(cost / 1_000_000.0)
    }
}

#[derive(Deserialize)]
pub(super) struct Snapshot {
    subscription: bool,
    rates: Option<Rates>,
    observed: Option<f64>,
    estimated: f64,
    agents: Vec<Agent>,
}

#[derive(Serialize)]
pub(super) struct Allocation {
    total: f64,
    agents: Vec<(f64, f64)>,
}

// Decimal rounding matches round(value, 10), including ties to even. Scaling
// by 1e10 before rounding would introduce a second floating-point rounding.
fn rounded(value: f64) -> f64 {
    if value <= 0.0 {
        return 0.0;
    }
    format!("{value:.10}").parse().unwrap()
}

fn sum(values: impl Iterator<Item = f64>) -> f64 {
    let (mut total, mut correction) = (0.0, 0.0);
    for value in values {
        let next = total + value;
        correction += if total >= value {
            (total - next) + value
        } else {
            (value - next) + total
        };
        total = next;
    }
    total + correction
}

impl Snapshot {
    pub(super) fn allocate(self) -> Result<Allocation> {
        let mut costs = Vec::with_capacity(self.agents.len());
        let total = if self.subscription {
            costs.resize(self.agents.len(), 0.0);
            0.0
        } else if let Some(rates) = &self.rates {
            // Compute the denominator once, even when every other model is unpriced.
            let tokens = sum(self.agents.iter().map(Agent::tokens));
            for agent in &self.agents {
                costs.push(if agent.configured {
                    agent.manual_cost(rates)
                } else if agent.estimate > 0.0 || tokens == 0.0 {
                    agent.estimate
                } else {
                    self.observed.unwrap_or_default() * agent.tokens() / tokens
                });
            }
            rounded(sum(costs.iter().copied()))
        } else {
            let total = rounded(self.observed.unwrap_or(self.estimated));
            let priced = self.agents.iter().filter(|a| a.estimate > 0.0);
            let priced_tokens = sum(priced.clone().map(Agent::tokens));
            let average = sum(priced.map(|a| a.estimate)) / priced_tokens.max(1.0);
            for agent in &self.agents {
                costs.push(if priced_tokens == 0.0 {
                    agent.tokens()
                } else if agent.estimate > 0.0 {
                    agent.estimate
                } else {
                    agent.tokens() * average
                });
            }
            let weight = sum(costs.iter().copied());
            for value in &mut costs {
                *value = if weight > 0.0 {
                    total * (*value / weight)
                } else {
                    0.0
                };
            }
            total
        };
        if !total.is_finite() || costs.iter().any(|v| !v.is_finite()) {
            return Err("invalid usage cost".into());
        }
        let agents = costs
            .into_iter()
            .zip(self.agents)
            .map(|(cost, agent)| (rounded(cost), rounded(agent.estimate)))
            .collect();
        Ok(Allocation { total, agents })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Provider {
    requests: u64,
    input_tokens: u64,
    cached_tokens: u64,
    cost: f64,
    cache_misses: u64,
    missed_tokens: u64,
}

#[derive(Deserialize)]
struct Call {
    provider: String,
    input: u64,
    cached: u64,
    agent: Option<String>,
    block: u64,
    cost: Option<f64>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Providers {
    #[serde(default)]
    last: BTreeMap<String, u64>,

    totals: BTreeMap<String, Provider>,
    #[serde(skip_serializing)]
    calls: Vec<Call>,
}

impl Providers {
    pub(super) fn accumulate(mut self) -> Result<Self> {
        for call in self.calls.drain(..) {
            let tally = self.totals.entry(call.provider).or_default();
            tally.requests = tally.requests.checked_add(1).ok_or("request overflow")?;
            tally.input_tokens = tally
                .input_tokens
                .checked_add(call.input)
                .ok_or("input overflow")?;
            tally.cached_tokens = tally
                .cached_tokens
                .checked_add(call.cached)
                .ok_or("cache overflow")?;
            if let Some(agent) = call.agent.filter(|s| !s.is_empty()) {
                let previous = self.last.insert(agent, call.input).unwrap_or_default();
                // Shrinking prompts indicate compaction. Partial cache blocks
                // can be billed again without indicating a cache miss.
                let missed = previous.saturating_sub(call.cached);
                if call.input >= previous && missed >= call.block {
                    tally.cache_misses =
                        tally.cache_misses.checked_add(1).ok_or("miss overflow")?;
                    tally.missed_tokens = tally
                        .missed_tokens
                        .checked_add(missed)
                        .ok_or("token overflow")?;
                }
            }
            if let Some(cost) = call.cost {
                tally.cost = rounded(tally.cost + cost);
                if !tally.cost.is_finite() {
                    return Err("invalid provider cost".into());
                }
            }
        }
        Ok(self)
    }
}

fn amount(v: &Value) -> f64 {
    v.as_f64()
        .or_else(|| v.as_str()?.trim().parse().ok())
        .filter(|n| n.is_finite() && *n >= 0.0)
        .unwrap_or_default()
}

// Older files can contain numeric strings or omit counters added later.
fn saved_providers(mut raw: Value) -> Option<BTreeMap<String, Provider>> {
    for row in raw.as_object_mut()?.values_mut() {
        for key in [
            "requests",
            "input_tokens",
            "cached_tokens",
            "cache_misses",
            "missed_tokens",
            "cost",
        ] {
            let Some(v) = row.get_mut(key) else { continue };
            if let Some(s) = v.as_str() {
                *v = if key == "cost" {
                    json!(s.trim().parse::<f64>().ok()?)
                } else {
                    json!(s.trim().parse::<u64>().ok()?)
                };
            } else if key != "cost" && v.is_f64() {
                let n = v.as_f64()?;
                if n.fract() != 0.0 || !(0.0..u64::MAX as f64).contains(&n) {
                    return None;
                }
                *v = json!(n as u64);
            }
        }
    }
    serde_json::from_value(raw).ok()
}

// Keep SDK data in the host. Return indices into the original array so even
// large request histories never make a round trip through the statistics pipe.
pub(super) fn restore(mut input: Value) -> Value {
    let providers = saved_providers(input["providers"].take());
    let observed = &input["observed_cost"];
    let mut agents = Vec::new();
    for (index, row) in input["agents"].as_array().into_iter().flatten().enumerate() {
        let id = match &row["agent_id"] {
            Value::String(s) => s.trim().to_string(),
            Value::Number(n) if n.as_f64() != Some(0.0) => n.to_string(),
            _ => continue,
        };
        if id.is_empty() {
            continue;
        }
        let mut metadata = json!({});
        for key in ["agent_name", "model"] {
            if let Some(s) = row[key].as_str().filter(|s| !s.is_empty()) {
                metadata[key] = json!(s)
            }
        }
        // A pre-estimate file may hold a share of an observed bill. Only keep
        // that share as a baseline if the SDK has a price for this model.
        let legacy = row.get("estimated_cost").is_none() && !observed.is_null();
        agents.push(
            json!({"index":index,"id":id,"metadata":metadata,"legacy":legacy,
            "estimate":amount(row.get("estimated_cost").unwrap_or(&row["cost"]))}),
        );
    }
    json!({"providers":providers,"agents":agents,"cost":amount(&input["cost"]),
        "observed":(!observed.is_null()).then(||amount(observed))})
}

#[cfg(test)]
mod tests;
