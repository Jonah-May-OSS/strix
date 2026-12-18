//! A single cached ledger per pipe. The host keeps an ordered journal so a
//! process restart or lost receipt can be recovered without double charging.
mod checkpoint;
use super::*;
use std::io::Write;
use std::sync::Arc;

#[derive(Default, Deserialize, Serialize)]
struct Input {
    cached_tokens: u64,
    cache_write_tokens: u64,
}
#[derive(Default, Deserialize, Serialize)]
struct Output {
    reasoning_tokens: u64,
}

#[derive(Default, Deserialize, Serialize)]
struct Entry {
    input_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
    input_tokens_details: Input,
    output_tokens_details: Output,
}

fn increment(value: &mut u64, delta: u64) -> Result<()> {
    *value = value.checked_add(delta).ok_or("token count overflow")?;
    Ok(())
}

#[derive(Default, Deserialize, Serialize)]
struct Counts {
    requests: u64,
    tokens: Entry,
    #[serde(with = "checkpoint")]
    entries: Vec<Arc<Entry>>,
}

fn details(v: &Value) -> &Value {
    if v.is_array() {
        &v[0]
    } else {
        v
    }
}
fn count(v: &Value) -> u64 {
    v.as_u64()
        .or_else(|| v.as_str()?.trim().parse().ok())
        .unwrap_or_default()
}
impl Entry {
    fn read(v: &Value) -> Self {
        let input = details(&v["input_tokens_details"]);
        let output = details(&v["output_tokens_details"]);
        Self {
            input_tokens: count(&v["input_tokens"]),
            output_tokens: count(&v["output_tokens"]),
            total_tokens: count(&v["total_tokens"]),
            input_tokens_details: Input {
                cached_tokens: count(&input["cached_tokens"]),
                cache_write_tokens: count(&input["cache_write_tokens"]),
            },
            output_tokens_details: Output {
                reasoning_tokens: count(&output["reasoning_tokens"]),
            },
        }
    }
}
impl Counts {
    fn read(v: &Value, new_request: bool) -> Self {
        let requests = count(&v["requests"]);
        let tokens = Entry::read(v);
        let mut entries: Vec<_> = v["request_usage_entries"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| row.is_object())
            .map(|row| Arc::new(Entry::read(row)))
            .collect();
        // The SDK synthesizes an entry only for a single new request. Older
        // saved totals without per-request history must stay that way.
        if new_request && entries.is_empty() && requests == 1 && tokens.total_tokens > 0 {
            entries.push(Arc::new(Entry::read(v)));
        }
        Self {
            requests,
            tokens,
            entries,
        }
    }
    fn add(&mut self, other: &Self) -> Result<()> {
        increment(&mut self.requests, other.requests)?;
        let a = &mut self.tokens;
        let b = &other.tokens;
        increment(&mut a.input_tokens, b.input_tokens)?;
        increment(&mut a.output_tokens, b.output_tokens)?;
        increment(&mut a.total_tokens, b.total_tokens)?;
        increment(
            &mut a.input_tokens_details.cached_tokens,
            b.input_tokens_details.cached_tokens,
        )?;
        increment(
            &mut a.input_tokens_details.cache_write_tokens,
            b.input_tokens_details.cache_write_tokens,
        )?;
        increment(
            &mut a.output_tokens_details.reasoning_tokens,
            b.output_tokens_details.reasoning_tokens,
        )?;
        self.entries.extend(other.entries.iter().cloned());
        Ok(())
    }
    fn view(&self) -> UsageView<'_> {
        let t = &self.tokens;
        UsageView {
            requests: self.requests,
            input_tokens: t.input_tokens,
            output_tokens: t.output_tokens,
            total_tokens: t.total_tokens,
            input_tokens_details: [&t.input_tokens_details],
            output_tokens_details: [&t.output_tokens_details],
            request_usage_entries: self.entries.iter().map(Arc::as_ref).collect(),
        }
    }
}

#[derive(Serialize)]
struct UsageView<'a> {
    requests: u64,
    input_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
    input_tokens_details: [&'a Input; 1],
    output_tokens_details: [&'a Output; 1],
    request_usage_entries: Vec<&'a Entry>,
}

#[derive(Default, Deserialize, Serialize)]
struct Account {
    counts: Counts,
    name: Option<String>,
    model: Option<String>,
    estimate: f64,
}
#[derive(Serialize)]
struct AccountView<'a> {
    #[serde(flatten)]
    usage: UsageView<'a>,
    agent_id: &'a str,
    agent_name: &'a str,
    model: Option<&'a str>,
    cost: f64,
    estimated_cost: f64,
}

#[derive(Serialize)]
struct Record<'a> {
    #[serde(flatten)]
    usage: UsageView<'a>,
    cost: f64,
    observed_cost: Option<f64>,
    agents: Vec<AccountView<'a>>,
    providers: &'a BTreeMap<String, Provider>,
}

#[derive(Default, Deserialize, Serialize)]
struct Ledger {
    #[serde(skip)]
    baseline: Value,
    total: Counts,
    estimated: f64,
    resumed: f64,
    observed: Option<f64>,
    agents: BTreeMap<String, Account>,
    providers: Providers,
}

#[derive(Deserialize)]
struct Query {
    id: String,
    offset: usize,
    mode: Mode,
    // The two samples come from the same host monotonic clock. They are
    // request-local so checkpoint replay never inherits a previous duration.
    clock_ns: Option<[u64; 2]>,
    priced: Option<std::collections::BTreeSet<usize>>,
    model: Option<String>,
    rates: Option<Rates>,
    subscription: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Import,
    Cost,
    Record,
    Delta,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Event {
    Add {
        id: String,
        name: Option<String>,
        model: Option<String>,
        estimate: estimate::Estimates,
        usage: Value,
    },
    Observed {
        cost: f64,
    },
    Provider(Call),
    Checkpoint {
        cost: f64,
        ledger: Box<Ledger>,
    },
}

fn text(row: &Value, k: &str) -> Option<String> {
    row[k].as_str().filter(|s| !s.is_empty()).map(str::to_owned)
}

fn account_id(row: &Value) -> Option<String> {
    match &row["agent_id"] {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) if n.as_f64() != Some(0.0) => Some(n.to_string()),
        _ => None,
    }
}

impl Ledger {
    fn load(mut raw: Value, priced: &std::collections::BTreeSet<usize>) -> Self {
        let providers = saved_providers(raw["providers"].take()).unwrap_or_default();
        let mut ledger = Self {
            total: Counts::read(&raw, false),
            resumed: amount(&raw["cost"]),
            estimated: amount(&raw["cost"]),
            observed: (!raw["observed_cost"].is_null()).then(|| amount(&raw["observed_cost"])),
            providers: Providers {
                totals: providers,
                ..Default::default()
            },
            ..Default::default()
        };
        for (index, row) in raw["agents"].as_array().into_iter().flatten().enumerate() {
            let Some(id) = account_id(row) else {
                continue;
            };
            let estimate = match row.get("estimated_cost") {
                Some(value) => amount(value),
                None if ledger.observed.is_none() || priced.contains(&index) => {
                    amount(&row["cost"])
                }
                None => 0.0,
            };
            ledger.agents.insert(
                id,
                Account {
                    counts: Counts::read(row, false),
                    name: text(row, "agent_name"),
                    model: text(row, "model"),
                    estimate,
                },
            );
        }
        ledger
    }
    fn apply(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Add {
                id,
                name,
                model,
                estimate,
                usage,
            } => {
                let estimate = estimate.total()?;
                let counts = Counts::read(&usage, true);
                self.total.add(&counts)?;
                let account = self.agents.entry(id).or_default();
                account.counts.add(&counts)?;
                if name.as_deref().is_some_and(|s| !s.is_empty()) {
                    account.name = name;
                }
                if model.as_deref().is_some_and(|s| !s.is_empty()) {
                    account.model = model;
                }
                self.estimated += estimate;
                account.estimate += estimate;
            }
            Event::Observed { cost } => {
                if cost > 0.0 {
                    *self.observed.get_or_insert(self.resumed) += cost;
                }
            }
            Event::Provider(call) => self.providers.calls.push(call),
            Event::Checkpoint { cost, ledger } => {
                *self = *ledger;
                self.checkpoint(cost)?;
            }
        }
        Ok(())
    }
    fn allocation(&self, q: &mut Query) -> Result<Allocation> {
        Snapshot {
            subscription: q.subscription,
            rates: q.rates.take(),
            observed: self.observed,
            estimated: self.estimated,
            agents: self
                .agents
                .values()
                .map(|account| {
                    let t = &account.counts.tokens;
                    Agent {
                        input: t.input_tokens,
                        output: t.output_tokens,
                        total: t.total_tokens,
                        cached: t.input_tokens_details.cached_tokens,
                        estimate: account.estimate,
                        configured: account.model == q.model,
                    }
                })
                .collect(),
        }
        .allocate()
    }
    fn record(&self, allocation: Allocation) -> Record<'_> {
        let agents = self
            .agents
            .iter()
            .zip(allocation.agents)
            .map(|((id, a), (cost, estimated_cost))| AccountView {
                usage: a.counts.view(),
                agent_id: id,
                agent_name: a.name.as_deref().unwrap_or(id),
                model: a.model.as_deref(),
                cost,
                estimated_cost,
            })
            .collect();
        Record {
            usage: self.total.view(),
            cost: allocation.total,
            observed_cost: self.observed,
            agents,
            providers: &self.providers.totals,
        }
    }
    fn totals(&self, cost: f64) -> Value {
        json!({"requests":self.total.requests,"input_tokens":self.total.tokens.input_tokens,
            "output_tokens":self.total.tokens.output_tokens,"total_tokens":self.total.tokens.total_tokens,"cost":cost})
    }
    fn delta(&self, cost: f64, clock_ns: Option<[u64; 2]>) -> Value {
        let baseline = &self.baseline;
        let mut usage = self.totals(cost);
        subtract(&mut usage, baseline);
        let mut providers = json!({});
        for (name, tally) in &self.providers.totals {
            let mut row = json!(tally);
            subtract(&mut row, &baseline["providers"][name]);
            if amount(&row["requests"]) > 0.0 {
                providers[name] = row;
            }
        }
        let [start, end] = clock_ns.unwrap_or_default();
        let duration = std::time::Duration::from_nanos(end.saturating_sub(start));
        json!({"usage":usage,"providers":providers,"duration_seconds":duration.as_secs_f64()})
    }
}

fn subtract(row: &mut Value, baseline: &Value) {
    if let Some(fields) = row.as_object_mut() {
        for (key, v) in fields {
            *v = json!((amount(v) - amount(&baseline[key])).max(0.0));
        }
    }
}

#[derive(Default)]
pub(crate) struct Worker {
    id: String,
    offset: usize,
    ledger: Ledger,
}

impl Worker {
    pub(crate) fn reply(&mut self, input: &str, mut out: impl Write) -> Result<()> {
        let (query, updates) = input.split_once('\t').ok_or("missing updates")?;
        let mut query: Query = serde_json::from_str(query)?;
        if matches!(query.mode, Mode::Import) {
            return self.import(query, updates, out);
        }
        if query.offset == 0 {
            *self = Self {
                id: query.id.clone(),
                ..Default::default()
            };
        } else if self.id != query.id || self.offset != query.offset {
            out.write_all(b"replay")?;
            return Ok(());
        }
        // Invalidate before mutation. On any error the caller replays the
        // journal from zero. A lost reply cannot cause a duplicate addition.
        let mut next = self.offset;
        self.offset = 0;
        for raw in updates.split('\t').filter(|s| !s.is_empty()) {
            self.ledger.apply(serde_json::from_str(raw)?)?;
            next = next.checked_add(1).ok_or("journal overflow")?;
        }
        self.ledger.providers = std::mem::take(&mut self.ledger.providers).accumulate()?;
        let allocation = self.ledger.allocation(&mut query)?;
        match query.mode {
            Mode::Import => unreachable!(),
            Mode::Cost => serde_json::to_writer(&mut out, &allocation.total)?,
            Mode::Record => serde_json::to_writer(&mut out, &self.ledger.record(allocation))?,
            Mode::Delta => serde_json::to_writer(
                &mut out,
                &self.ledger.delta(allocation.total, query.clock_ns),
            )?,
        }
        self.offset = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
