//! Convert the SDK usage snapshot to per-request pricing inputs. The SDK
//! applies model-specific rates. Only its numeric answers enter the journal.
use super::*;

fn tokens(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| value.as_str()?.trim().parse().ok())
        .unwrap_or_else(|| amount(value) as u64)
}

fn details(value: &Value) -> Option<Value> {
    match value {
        Value::Array(items) => items.iter().find_map(details),
        Value::Object(fields) => {
            let fields: serde_json::Map<_, _> = fields
                .iter()
                .filter(|(key, value)| key.ends_with("_tokens") && !value.is_null())
                .map(|(key, value)| (key.clone(), json!(tokens(value))))
                .collect();
            (!fields.is_empty()).then_some(Value::Object(fields))
        }
        _ => None,
    }
}

fn entry(row: &Value) -> Option<Value> {
    let input = tokens(&row["input_tokens"]);
    let output = tokens(&row["output_tokens"]);
    let mut total = tokens(&row["total_tokens"]);
    if total == 0 {
        total = input.saturating_add(output);
    }
    if total == 0 {
        return None;
    }
    let mut payload =
        json!({"prompt_tokens":input,"completion_tokens":output,"total_tokens":total});
    for (from, to) in [
        ("input_tokens_details", "prompt_tokens_details"),
        ("output_tokens_details", "completion_tokens_details"),
    ] {
        if let Some(counts) = details(&row[from]) {
            payload[to] = counts;
        }
    }
    Some(payload)
}

pub(crate) fn batch(usage: &Value) -> Vec<Value> {
    match usage["request_usage_entries"].as_array() {
        Some(rows) if !rows.is_empty() => rows.iter().filter_map(entry).collect(),
        _ => entry(usage).into_iter().collect(),
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Estimates {
    Single(f64),
    Batch(Vec<f64>),
}

impl Estimates {
    pub(super) fn total(self) -> Result<f64> {
        let total = match self {
            Self::Single(n) => n,
            Self::Batch(values) => sum(values.into_iter().filter(|n| *n > 0.0)),
        };
        if !total.is_finite() {
            return Err("cost estimate overflow".into());
        }
        Ok(total.max(0.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_fallback_handles_cache_and_reasoning_details() {
        let usage = json!({"input_tokens":"12","output_tokens":3,"total_tokens":0,
            "input_tokens_details":[{},{"cached_tokens":4,"cache_write_tokens":2,"private":"x","audio_tokens":null}],
            "output_tokens_details":[{"reasoning_tokens":2}], "request_usage_entries":[]});
        assert_eq!(
            batch(&usage),
            [
                json!({"prompt_tokens":12,"completion_tokens":3,"total_tokens":15,
            "prompt_tokens_details":{"cached_tokens":4,"cache_write_tokens":2},
            "completion_tokens_details":{"reasoning_tokens":2}})
            ]
        );
    }

    #[test]
    fn history_never_double_prices_aggregate_or_empty_requests() {
        let rows = batch(&json!({"total_tokens":999,"request_usage_entries":[
            {"input_tokens":-1,"output_tokens":"invalid"},null,
            {"input_tokens":5,"total_tokens":8},{"output_tokens":2,"input_tokens_details":{"cached_tokens":0}}
        ]}));
        assert_eq!(
            rows,
            [
                json!({"prompt_tokens":5,"completion_tokens":0,"total_tokens":8}),
                json!({"prompt_tokens":0,"completion_tokens":2,"total_tokens":2,"prompt_tokens_details":{"cached_tokens":0}})
            ]
        );
        assert!(batch(&json!({"total_tokens":1,"request_usage_entries":[{}]})).is_empty());
    }

    #[test]
    fn token_counts_keep_integer_precision() {
        let count = (1u64 << 53) + 1;
        let row = entry(&json!({"input_tokens":count.to_string(),"output_tokens":1})).unwrap();
        assert_eq!(row["prompt_tokens"], count);
        assert_eq!(row["total_tokens"], count + 1);
    }

    #[test]
    fn replay_totals_only_positive_estimates_and_rejects_overflow() {
        assert_eq!(Estimates::Batch(vec![]).total().unwrap(), 0.0);
        assert_eq!(
            Estimates::Batch(vec![0.125, 0.0, -0.5, 0.25])
                .total()
                .unwrap(),
            0.375
        );
        assert_eq!(Estimates::Single(0.375).total().unwrap(), 0.375);
        assert!(Estimates::Batch(vec![f64::MAX, f64::MAX]).total().is_err());
    }
}
