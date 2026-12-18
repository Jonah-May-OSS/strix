//! Reconcile the numeric fields from the SDK, gateway and provider receipt.
//! The host strips request bodies, credentials and unrelated headers.
use super::{amount, Value};

fn positive(v: &Value) -> Option<f64> {
    v.as_f64().filter(|n| *n > 0.0 && n.is_finite())
}

pub(crate) fn read(row: &Value) -> (Option<f64>, u64, u64) {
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
}
