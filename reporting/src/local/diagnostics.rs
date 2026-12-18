//! Diagnostic projections receive header names, type flags and byte counts.
//! Provider headers and event values stay in the SDK process.
use serde_json::{json, Value};
use std::collections::HashSet;

const REQUEST_IDS: [&str; 6] = [
    "request-id",
    "x-request-id",
    "x-amzn-requestid",
    "x-amz-request-id",
    "x-goog-request-id",
    "x-generation-id",
];

pub(super) fn headers(keys: Vec<(String, bool)>) -> Value {
    let mut selected = Vec::new();
    let mut seen = HashSet::new();
    let mut request = None;
    for (index, (key, is_text)) in keys.into_iter().enumerate() {
        let lower = key.to_lowercase();
        let key = lower.strip_prefix("llm_provider-").unwrap_or(&lower);
        if is_text {
            if let Some(priority) = REQUEST_IDS.iter().position(|id| *id == key) {
                request = Some(request.map_or((priority, index), |prev: (usize, usize)| {
                    prev.min((priority, index))
                }));
            }
        }
        if selected.len() == 64 {
            continue;
        }
        let normalized = key.replace('_', "-").trim().to_string();
        if !normalized.is_empty() && seen.insert(normalized.clone()) {
            selected.push((normalized, index));
        }
    }
    json!({"request":request.map(|(_,i)|i),"fields":selected,"width":512})
}

// Counts include JSON quotes and escapes. Adding "_dropped" costs its key,
// colon, brackets, the encoded names and separating commas. If even the
// names cannot fit, truncate the list rather than exceeding the byte cap.
pub(super) fn budget(sizes: Vec<(usize, usize)>, limit: usize) -> Value {
    let mut order: Vec<_> = (0..sizes.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(sizes[i].1));
    let mut used = 1u128
        + sizes
            .iter()
            .map(|&(k, v)| k as u128 + v as u128 + 2)
            .sum::<u128>();
    let cap = limit as u128;
    if used <= cap {
        return json!({"removed":[],"named":0});
    }
    let mut names = 0u128;
    let mut removed = Vec::new();
    let overhead = r#""_dropped":[]"#.len() as u128 + 1;
    for i in order {
        let (k, v) = sizes[i];
        used -= k as u128 + v as u128 + 2;
        names += k as u128 + 1;
        removed.push(i);
        if used + overhead + names - 1 <= cap {
            break;
        }
    }
    let mut named = removed.len();
    while named > 0 && used + overhead + names - 1 > cap {
        named -= 1;
        names -= sizes[removed[named]].0 as u128 + 1;
    }
    json!({"removed":removed,"named":named})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_header_priority_is_independent_of_display_order() {
        for id in REQUEST_IDS {
            for prefix in ["", "llm_provider-"] {
                let plan = headers(vec![
                    ("cf-ray".into(), true),
                    (format!("{prefix}{id}"), true),
                ]);
                assert_eq!(plan["request"], 1);
            }
        }
        let plan = headers(vec![
            ("x-request-id".into(), true),
            ("Request-Id".into(), true),
            ("request-id".into(), true),
        ]);
        assert_eq!(plan["request"], 1);
        assert_eq!(
            plan["fields"],
            json!([["x-request-id", 0], ["request-id", 1]])
        );
        assert_eq!(
            headers(vec![("request-id".into(), false), ("cf-ray".into(), true)])["request"],
            Value::Null
        );
    }
    #[test]
    fn headers_are_normalized_and_bounded() {
        let mut keys: Vec<_> = (0..200)
            .map(|i| (format!("llm_provider-X_{i}"), true))
            .collect();
        keys.push(("request-id".into(), true));
        let plan = headers(keys);
        assert_eq!(plan["fields"].as_array().unwrap().len(), 64);
        assert_eq!(plan["fields"][0], json!(["x-0", 0]));
        assert_eq!(plan["width"], 512);
        assert_eq!(plan["request"], 200);
    }
    #[test]
    fn byte_budget_includes_dropped_names_and_punctuation() {
        assert_eq!(
            budget(vec![(7, 1), (6, 6500), (8, 208)], 1024),
            json!({"removed":[1],"named":1})
        );
        assert_eq!(budget(vec![(3, 1)], 7)["removed"], json!([]));
        assert_eq!(budget(vec![(3, 100)], 18)["named"], 1);
        assert_eq!(budget(vec![(3, 100)], 17)["named"], 0);
        assert_eq!(budget(vec![(3, 25), (3, 25)], 40)["removed"], json!([0, 1]));
    }
}
