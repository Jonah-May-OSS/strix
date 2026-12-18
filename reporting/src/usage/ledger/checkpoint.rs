//! Normalize saved accounting into one private, replayable journal event.
//! Retain only typed counters. The public report format stays unchanged.
use super::*;
use serde::{Deserializer, Serializer};
use std::collections::{BTreeSet, HashMap, HashSet};

// Both the aggregate and each account have per-request history. Store six
// counters per entry instead of repeating the public JSON field names.
pub(super) fn serialize<S: Serializer>(
    entries: &[Arc<Entry>],
    out: S,
) -> std::result::Result<S::Ok, S::Error> {
    out.collect_seq(entries.iter().map(|e| {
        [
            e.input_tokens,
            e.output_tokens,
            e.total_tokens,
            e.input_tokens_details.cached_tokens,
            e.input_tokens_details.cache_write_tokens,
            e.output_tokens_details.reasoning_tokens,
        ]
    }))
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<Vec<Arc<Entry>>, D::Error> {
    struct Entries;

    impl<'de> serde::de::Visitor<'de> for Entries {
        type Value = Vec<Arc<Entry>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a sequence of six-counter usage entries")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            while let Some(row) = seq.next_element::<[u64; 6]>()? {
                let [input_tokens, output_tokens, total_tokens, cached_tokens, cache_write_tokens, reasoning_tokens] =
                    row;
                entries.push(Arc::new(Entry {
                    input_tokens,
                    output_tokens,
                    total_tokens,
                    input_tokens_details: Input {
                        cached_tokens,
                        cache_write_tokens,
                    },
                    output_tokens_details: Output { reasoning_tokens },
                }));
            }
            Ok(entries)
        }
    }
    input.deserialize_seq(Entries)
}

#[derive(Serialize)]
struct Checkpoint<'a> {
    kind: &'static str,
    cost: f64,
    ledger: &'a Ledger,
}

// Deserialize current request histories straight into typed counters. A
// generic JSON tree per token entry costs far more than the counters themselves.
// Flatten only the small metadata objects so legacy numeric strings keep the
// same interpretation as before.
#[derive(Deserialize)]
struct SavedDocument {
    request_usage_entries: Vec<Entry>,
    agents: Vec<SavedAccount>,
    #[serde(flatten)]
    metadata: Value,
}

#[derive(Deserialize)]
struct SavedAccount {
    request_usage_entries: Vec<Entry>,
    #[serde(flatten)]
    metadata: Value,
}

impl SavedDocument {
    fn load(mut self) -> Ledger {
        let mut history = BTreeMap::new();
        self.metadata["agents"] = Value::Array(
            self.agents
                .into_iter()
                .map(|row| {
                    if let Some(id) = account_id(&row.metadata) {
                        history.insert(id, row.request_usage_entries);
                    }
                    row.metadata
                })
                .collect(),
        );
        let mut ledger = Ledger::load(self.metadata, &BTreeSet::new());
        ledger.total.entries = self
            .request_usage_entries
            .into_iter()
            .map(Arc::new)
            .collect();
        for (id, entries) in history {
            if let Some(account) = ledger.agents.get_mut(&id) {
                account.counts.entries = entries.into_iter().map(Arc::new).collect();
            }
        }
        ledger
    }
}

// The SDK receives only model names and token counters. Keep the mapping to
// saved rows here, so a quote can never select an arbitrary saved agent.
#[derive(Clone, Copy, Eq, Hash, PartialEq, Serialize)]
struct QuoteRow {
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
    prompt_tokens_details: Input,
    completion_tokens_details: Output,
}

impl QuoteRow {
    fn read(row: &Value) -> Option<Self> {
        let t = Entry::read(row);
        let total = if t.total_tokens == 0 {
            t.input_tokens.saturating_add(t.output_tokens)
        } else {
            t.total_tokens
        };
        (total > 0).then_some(Self {
            prompt_tokens: t.input_tokens,
            completion_tokens: t.output_tokens,
            total_tokens: total,
            prompt_tokens_details: t.input_tokens_details,
            completion_tokens_details: t.output_tokens_details,
        })
    }
}

#[derive(Serialize)]
struct LegacyBatch<'a>(&'a str, Vec<QuoteRow>, #[serde(skip)] Vec<usize>);

fn pricing_batches(record: &Value) -> Vec<LegacyBatch<'_>> {
    if record["observed_cost"].is_null() {
        return vec![];
    }
    let mut groups = HashMap::<(&str, Vec<QuoteRow>), Vec<usize>>::new();
    for (index, row) in record["agents"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let Some(model) = row["model"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        if account_id(row).is_none()
            || row.get("estimated_cost").is_some()
            || amount(&row["cost"]) == 0.0
        {
            continue;
        }
        // Legacy lookup asks whether any request is priceable. Repeated
        // counters need only one lookup. Live accounting still prices every row.
        let mut history = row["request_usage_entries"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| v.is_object())
            .peekable();
        let unique = if history.peek().is_some() {
            let mut seen = HashSet::new();
            history
                .filter_map(QuoteRow::read)
                .filter(|v| seen.insert(*v))
                .collect::<Vec<_>>()
        } else {
            QuoteRow::read(row).into_iter().collect()
        };
        if !unique.is_empty() {
            groups.entry((model, unique)).or_default().push(index);
        }
    }
    let mut batches: Vec<_> = groups
        .into_iter()
        .map(|((model, rows), indexes)| LegacyBatch(model, rows, indexes))
        .collect();
    batches.sort_unstable_by_key(|batch| batch.2[0]);
    batches
}

impl Ledger {
    pub(super) fn checkpoint(&mut self, cost: f64) -> crate::Result<()> {
        self.baseline = self.totals(cost);
        self.baseline["providers"] = serde_json::to_value(&self.providers.totals)?;
        Ok(())
    }
}

// Import starts a new accounting period. Compaction must instead preserve the
// existing process baseline, including any historical cost and provider totals.
#[derive(Serialize)]
struct Compact<'a> {
    kind: &'static str,
    baseline: &'a Value,
    ledger: &'a Ledger,
}

impl Worker {
    pub(super) fn compact(&mut self, mut out: impl Write) -> Result<bool> {
        use sha2::{Digest, Sha256};
        let event = serde_json::to_vec(&Compact {
            kind: "compact",
            baseline: &self.ledger.baseline,
            ledger: &self.ledger,
        })?;
        // Wait for geometric growth before paying to serialize history again.
        self.compact_at = event.len().saturating_mul(2);
        if event.len() >= self.journal_bytes {
            return Ok(false);
        }
        // Rotate the identity even if the previous offset was also one. If
        // the host loses this frame, its next request must replay the old log.
        let digest = Sha256::new()
            .chain_update(self.id.as_bytes())
            .chain_update(&event)
            .finalize();
        let id = format!("{digest:x}");
        write!(out, "compact\t{id}\t")?;
        out.write_all(&event)?;
        out.write_all(b"\t")?;
        self.journal_bytes = event.len();
        self.id = id;
        Ok(true)
    }

    pub(super) fn import<W: Write>(
        &mut self,
        mut query: Query,
        input: &str,
        mut out: W,
        write_document: impl FnOnce(&mut W, Record<'_>) -> Result<()>,
    ) -> crate::Result<()> {
        if query.offset != 0 {
            return Err("unexpected import offset".into());
        }
        let current = serde_json::from_str::<SavedDocument>(input)
            .ok()
            .filter(|doc| {
                query.quotes.is_none()
                    && doc
                        .agents
                        .iter()
                        .all(|a| a.metadata.get("estimated_cost").is_some())
            });
        let mut ledger = if let Some(doc) = current {
            doc.load()
        } else {
            let raw: Value = serde_json::from_str(input)?;
            if !raw.is_object() {
                return Err("expected saved usage object".into());
            }
            let batches = pricing_batches(&raw);
            let mut priced = BTreeSet::new();
            if let Some(quotes) = query.quotes.take() {
                if batches.is_empty() || quotes.len() != batches.len() {
                    return Err("unexpected legacy quote count".into());
                }
                for (batch, quote) in batches.into_iter().zip(quotes) {
                    if quote.is_some_and(|value| value.is_finite() && value > 0.0) {
                        priced.extend(batch.2);
                    }
                }
            } else if !batches.is_empty() {
                out.write_all(b"price\t")?;
                serde_json::to_writer(out, &batches)?;
                return Ok(());
            }
            Ledger::load(raw, &priced)
        };
        let allocation = ledger.allocation(&mut query)?;
        ledger.checkpoint(allocation.total)?;
        out.write_all(b"ready\t")?;
        serde_json::to_writer(
            &mut out,
            &Checkpoint {
                kind: "checkpoint",
                cost: allocation.total,
                ledger: &ledger,
            },
        )?;
        out.write_all(b"\t")?;
        write_document(&mut out, ledger.record(allocation))?;
        *self = Self {
            id: query.id,
            offset: 1,
            journal_bytes: 0,
            compact_at: input.len(),
            ledger,
        };
        Ok(())
    }
}
