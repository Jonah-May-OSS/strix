//! Normalize saved accounting into one private, replayable journal event.
//! Retain only typed counters. The public report format stays unchanged.
use super::*;
use serde::{Deserializer, Serializer};
use std::collections::BTreeSet;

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

impl Ledger {
    fn pricing_rows(record: &Value) -> Vec<usize> {
        if record["observed_cost"].is_null() {
            return vec![];
        }
        record["agents"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
            .filter(|(_, row)| {
                row.get("estimated_cost").is_none()
                    && row["model"].as_str().is_some_and(|s| !s.is_empty())
                    && amount(&row["cost"]) > 0.0
            })
            .map(|(index, _)| index)
            .collect()
    }

    pub(super) fn checkpoint(&mut self, cost: f64) -> crate::Result<()> {
        self.baseline = self.totals(cost);
        self.baseline["providers"] = serde_json::to_value(&self.providers.totals)?;
        Ok(())
    }
}

impl Worker {
    pub(super) fn import(
        &mut self,
        mut query: Query,
        input: &str,
        mut out: impl Write,
    ) -> crate::Result<()> {
        if query.offset != 0 {
            return Err("unexpected import offset".into());
        }
        let current = serde_json::from_str::<SavedDocument>(input)
            .ok()
            .filter(|doc| {
                query.priced.is_none()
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
            let candidates = Ledger::pricing_rows(&raw);
            let priced = match query.priced.take() {
                None if !candidates.is_empty() => {
                    out.write_all(b"price\t")?;
                    serde_json::to_writer(out, &candidates)?;
                    return Ok(());
                }
                Some(rows) => {
                    if rows.iter().any(|i| candidates.binary_search(i).is_err()) {
                        return Err("unexpected legacy usage index".into());
                    }
                    rows
                }
                None => BTreeSet::new(),
            };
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
        // Most reports already have canonical counters and current rates.
        // Reuse the host document only on an exact serialized match.
        let document = serde_json::to_vec(&ledger.record(allocation))?;
        if document == input.as_bytes() {
            out.write_all(b"same")?;
        } else {
            out.write_all(&document)?;
        }
        *self = Self {
            id: query.id,
            offset: 1,
            ledger,
        };
        Ok(())
    }
}
