//! Reconcile the numeric fields from the SDK, gateway and provider receipt.
//! The host strips request bodies, credentials and unrelated headers.
use super::{amount, BTreeMap, Result, Value};

fn positive(v: &Value) -> Option<f64> {
    v.as_f64().filter(|n| *n > 0.0 && n.is_finite())
}

fn read(row: &Value) -> (Option<f64>, u64, u64) {
    let cost = positive(&row["callback"])
        .or_else(|| positive(&row["hidden"]))
        .or_else(|| Some(amount(&row["header"])).filter(|n| *n > 0.0))
        .or_else(|| {
            let mut total = positive(&row["cost"]).unwrap_or_default();
            if row["byok"] == true {
                total += positive(&row["upstream"]).unwrap_or_default();
            }
            (total > 0.0 && total.is_finite()).then_some(total)
        });
    (
        cost,
        amount(&row["input"]) as u64,
        amount(&row["cached"]) as u64,
    )
}

// A stateless transition lets the host retry a lost response even after a
// worker restart. Only outstanding stream ids and their charges survive.
#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Remember,
    Settle,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Callback {
    action: Action,
    id: Option<String>,
    fields: Value,
    model: Option<String>,
    response_model: Option<String>,
    provider: Option<String>,
    agent: Option<String>,
    block: Option<std::num::NonZeroU64>,
    #[serde(default)]
    subscription: bool,
}

#[derive(serde::Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum JournalEntry {
    Provider(super::Call),
}

pub(crate) fn transition(input: &str, mut out: impl std::io::Write) -> Result<()> {
    let (query, checkpoint) = input.split_once('\t').ok_or("missing billing checkpoint")?;
    let row: Callback = serde_json::from_str(query)?;
    let mut pending: BTreeMap<String, f64> = serde_json::from_str(checkpoint)?;
    if pending
        .iter()
        .any(|(id, cost)| id.is_empty() || *cost <= 0.0)
    {
        return Err("invalid pending charge".into());
    }
    let id = row.id.filter(|s| !s.is_empty());
    let (direct, tokens, cached) = read(&row.fields);
    let changed;
    match row.action {
        Action::Remember => {
            changed = match (id, direct) {
                (Some(id), Some(cost)) => pending.insert(id, cost) != Some(cost),
                _ => false,
            };
            // Without an active ledger only the pending charge is needed.
            let event = row.block.map(|block| {
                JournalEntry::Provider(super::Call {
                    provider: row
                        .provider
                        .filter(|name| !name.is_empty())
                        .unwrap_or_else(|| "unknown".into()),
                    input: tokens,
                    cached,
                    agent: row.agent,
                    block: block.get(),
                    cost: (!row.subscription).then_some(direct.unwrap_or_default()),
                })
            });
            serde_json::to_writer(&mut out, &event)?;
        }
        Action::Settle => {
            let mut quote = None;
            // Retire a matching stream even if the gateway supplied its own
            // authoritative charge, so a later callback cannot reuse it.
            let streamed = id.and_then(|id| pending.remove(&id));
            changed = streamed.is_some();
            let selected = direct.or(streamed);
            if selected.is_none()
                && ["input", "output", "total"]
                    .iter()
                    .any(|key| amount(&row.fields[*key]) > 0.0)
            {
                quote = row
                    .model
                    .filter(|name| !name.is_empty())
                    .or_else(|| row.response_model.filter(|name| !name.is_empty()))
                    .map(|model| (model, row.provider));
            }
            serde_json::to_writer(&mut out, &(selected, quote))?;
        }
    }
    // The host never needs to decode, escape or re-encode pending IDs.
    out.write_all(b"\t")?;
    if changed {
        serde_json::to_writer(out, &pending)?;
    } else {
        out.write_all(b"same")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn provider_receipts_bill_upstream_only_for_byok() {
        assert_eq!(read(&json!({"cost":0.003168})).0, Some(0.003168));
        assert_eq!(
            read(&json!({"cost":0,"byok":true,"upstream":6.75e-6})).0,
            Some(6.75e-6)
        );
        assert!(
            (read(&json!({"cost":0.01,"byok":true,"upstream":0.2}))
                .0
                .unwrap()
                - 0.21)
                .abs()
                < 1e-12
        );
        assert_eq!(
            read(&json!({"cost":0.05,"byok":false,"upstream":0.04})).0,
            Some(0.05)
        );
        assert_eq!(
            read(&json!({"cost":-1,"input":"10","cached":2})),
            (None, 10, 2)
        );
        assert_eq!(read(&Value::Null), (None, 0, 0));
    }
    #[test]
    fn reported_cost_precedence_and_missing_prices() {
        let mut v = json!({"callback":1,"hidden":2,"header":"3.25","cost":4,"upstream":100});
        assert_eq!(read(&v).0, Some(1.0));
        v["callback"] = json!(0);
        assert_eq!(read(&v).0, Some(2.0));
        v["hidden"] = json!(-1);
        assert_eq!(read(&v).0, Some(3.25));
        v["header"] = json!("NaN");
        assert_eq!(read(&v).0, Some(4.0));
        v["cost"] = Value::Null;
        assert_eq!(read(&v).0, None);
    }

    fn step(state: &str, row: Value) -> Value {
        let input = format!("{row}\t{state}");
        let mut frame = Vec::new();
        transition(&input, &mut frame).unwrap();
        let text = std::str::from_utf8(&frame).unwrap();
        let (payload, next) = text.split_once('\t').unwrap();
        let result: Value = serde_json::from_str(payload).unwrap();
        let checkpoint = if next == "same" { state } else { next };
        json!([result, checkpoint])
    }

    #[test]
    fn charges_are_isolated_replayable_and_consumed_once() {
        let mut state = "{}".to_owned();
        for (id, cost) in [("a", 0.1), ("b", 0.2), ("a", 0.42)] {
            let result = step(
                &state,
                json!({"action":"remember","id":id,"fields":{"cost":cost}}),
            );
            state = result[1].as_str().unwrap().to_owned();
        }
        let settle = json!({"action":"settle","id":"a","fields":{"input":10},"model":"demo"});
        let first = step(&state, settle.clone());
        assert_eq!(first, step(&state, settle.clone()));
        assert_eq!(first[0][0], 0.42);
        assert!(first[0][1].is_null());
        let second = step(first[1].as_str().unwrap(), settle);
        assert!(second[0][0].is_null());
        assert_eq!(second[0][1], json!(["demo", null]));
        let last = step(
            second[1].as_str().unwrap(),
            json!({"action":"settle","id":"b","fields":{}}),
        );
        assert_eq!(last, json!([[0.2, null], "{}"]));
    }

    #[test]
    fn a_full_partition_replays_in_reverse_order_without_reencoding_unchanged_state() -> Result<()>
    {
        let mut state = "{}".to_owned();
        for n in 0..300 {
            let row =
                json!({"action":"remember","id":format!("stream\t{n}\n"),"fields":{"cost":n+1}});
            let result = step(&state, row.clone());
            state = result[1].as_str().unwrap().to_owned();
            assert!(!state.contains(['\r', '\n', '\t']));
            if n == 299 {
                let mut out = Vec::new();
                transition(&format!("{row}\t{state}"), &mut out)?;
                assert!(out.ends_with(b"\tsame"));
            }
        }
        for n in (0..300).rev() {
            let row = json!({"action":"settle","id":format!("stream\t{n}\n"),"fields":{}});
            let result = step(&state, row);
            assert_eq!(result[0][0].as_f64(), Some((n + 1) as f64));
            state = result[1].as_str().unwrap().to_owned();
        }
        assert_eq!(state, "{}");
        Ok(())
    }

    #[test]
    fn direct_charge_retires_pending_stream_even_with_estimate_inputs() {
        let result = step(
            r#"{"id":0.9}"#,
            json!({"action":"settle","id":"id",
            "fields":{"callback":0.125,"cost":0.5,"total":100},"model":"demo"}),
        );
        assert_eq!(result, json!([[0.125, null], "{}"]));
    }

    #[test]
    fn ignore_empty_streams_and_unpriced_callbacks() {
        for (id, fields) in [
            ("", json!({"cost":0.5})),
            ("gen-none", json!({"input":10})),
            ("id", json!({"cost":-1})),
        ] {
            assert_eq!(
                step("{}", json!({"action":"remember","id":id,"fields":fields}))[1],
                "{}"
            );
        }
        for fields in [json!({}), json!({"input":0}), json!({"output":-3})] {
            assert_eq!(
                step("{}", json!({"action":"settle","model":"m","fields":fields})),
                json!([[null, null], "{}"])
            );
        }
        assert!(transition("missing", Vec::new()).is_err());
        assert!(transition(
            "{\"action\":\"settle\",\"fields\":{}}\t{\"bad\":-1}",
            Vec::new()
        )
        .is_err());
    }

    #[test]
    fn sdk_quote_needs_activity_and_a_model() {
        for key in ["input", "output", "total"] {
            let mut row = json!({"action":"settle","fields":{(key):15},"provider":"gateway"});
            assert!(step("{}", row.clone())[0][1].is_null());
            row["response_model"] = json!("fallback");
            row["model"] = json!("");
            assert_eq!(
                step("{}", row.clone())[0][1],
                json!(["fallback", "gateway"])
            );
            row["model"] = json!("requested");
            assert_eq!(step("{}", row)[0][1], json!(["requested", "gateway"]));
        }
    }

    #[test]
    fn provider_totals_and_pending_charge_share_the_same_receipt() {
        let mut row =
            json!({"action":"remember","fields":{"input":1000,"cached":900,"cost":0.002}});
        row["id"] = json!("gen-a");
        let pending = r#"{"gen-a":0.002}"#;
        assert_eq!(step("{}", row.clone()), json!([null, pending]));
        row["block"] = json!(128);
        let mut event = json!({"kind":"provider","provider":"unknown","input":1000,"cached":900,
            "agent":null,"block":128,"cost":0.002});
        assert_eq!(step("{}", row.clone()), json!([event, pending]));
        row["provider"] = json!("Together");
        row["subscription"] = json!(true);
        event["provider"] = json!("Together");
        event["cost"] = Value::Null;
        assert_eq!(step("{}", row), json!([event, pending]));
    }
}
