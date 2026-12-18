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

/// Host clock samples are transient. Only counters and SDK quotes enter the journal.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preparation {
    id: String,
    name: Option<String>,
    model: Option<String>,
    priced: bool,
    publication: Option<[u64; 2]>,
    now_ns: Option<u64>,
    usage: Value,
}

fn deadline(started: u64, finished: u64) -> u64 {
    let elapsed = finished.saturating_sub(started);
    finished.saturating_add(elapsed.saturating_mul(20).max(5_000_000_000))
}

pub(super) fn active(usage: &Value) -> bool {
    ["requests", "input_tokens", "output_tokens", "total_tokens"]
        .iter()
        .any(|key| tokens(&usage[*key]) > 0)
        || usage["request_usage_entries"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
}

#[derive(Serialize)]
pub(crate) struct Plan(Option<f64>, Vec<Value>, Prepared);

/// Only the local SDK's numeric answers are missing from this receipt.
#[derive(Serialize, Deserialize)]
pub(super) struct Prepared(
    pub ledger::Counts,
    pub String,
    pub Option<String>,
    pub Option<String>,
);

/// Keep potentially long request histories opaque to the SDK host.
pub(crate) fn write_plan(input: &str, mut out: impl std::io::Write) -> Result<()> {
    match prepare(input)? {
        None => out.write_all(b"null")?,
        Some(Plan(delay, rows, receipt)) => {
            serde_json::to_writer(&mut out, &(delay, rows))?;
            out.write_all(b"\t")?;
            serde_json::to_writer(out, &receipt)?;
        }
    }
    Ok(())
}

/// No clock means the host has no save callback or already has a pending timer.
/// Zero delay requests immediate publication, otherwise arm one event-loop timer.
pub(crate) fn prepare(input: &str) -> Result<Option<Plan>> {
    let request: Preparation = serde_json::from_str(input)?;
    if !active(&request.usage) {
        return Ok(None);
    }
    let delay = request.now_ns.map(|now| {
        let due = request
            .publication
            .map_or(0, |[start, end]| deadline(start, end));
        due.saturating_sub(now) as f64 / 1_000_000_000.0
    });
    let rows = if request.priced {
        batch(&request.usage)
    } else {
        Vec::new()
    };
    Ok(Some(Plan(
        delay,
        rows,
        Prepared(
            ledger::Counts::read(&request.usage, true),
            request.id,
            request.name,
            request.model,
        ),
    )))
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
    #[test]
    fn usage_deadline_is_measured_from_completion_and_widens_for_slow_saves() {
        let start = 3_000_000_000;
        for (elapsed, interval) in [
            (0, 5_000_000_000),
            (250_000_000, 5_000_000_000),
            (250_000_001, 5_000_000_020),
            (60_000_000_000, 1_200_000_000_000),
        ] {
            let end = start + elapsed;
            assert_eq!(deadline(start, end), end + interval);
        }
        assert_eq!(deadline(start, 1), 5_000_000_001);
        assert_eq!(deadline(0, u64::MAX), u64::MAX);
        assert_eq!(deadline(u64::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn sdk_admission_includes_request_only_and_history_only_snapshots() {
        for key in ["requests", "input_tokens", "output_tokens", "total_tokens"] {
            assert!(active(&json!({(key):1})));
        }
        assert!(active(&json!({"request_usage_entries":[{}]})));
        assert!(!active(
            &json!({"requests":0,"input_tokens_details":{"cached_tokens":2}})
        ));
        assert!(!active(&json!({"request_usage_entries":[]})));
    }

    #[test]
    fn first_save_is_immediate_and_bursts_have_one_timer() -> Result<()> {
        let mut input = json!({"id":"agent","usage":{"requests":1,"total_tokens":10},"priced":false,"now_ns":42});
        let plan = |row: &Value| prepare(&row.to_string()).unwrap().unwrap();
        assert_eq!(plan(&input).0, Some(0.0));
        assert!(plan(&input).1.is_empty());
        input["publication"] = json!([0, 1_000_000_000]);
        input["now_ns"] = json!(2_000_000_000);
        assert_eq!(plan(&input).0, Some(19.0));
        input["now_ns"] = Value::Null;
        for _ in 0..50 {
            assert_eq!(plan(&input).0, None);
        }
        input["now_ns"] = json!(21_000_000_000u64);
        assert_eq!(plan(&input).0, Some(0.0));
        input["priced"] = json!(true);
        assert_eq!(plan(&input).1[0]["total_tokens"], 10);
        input["usage"] = json!({});
        assert!(prepare(&input.to_string())?.is_none());
        Ok(())
    }
}
