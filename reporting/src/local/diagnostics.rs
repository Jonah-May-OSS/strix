//! Diagnostic projections receive header names, type flags and byte counts.
//! Provider headers and event values stay in the SDK process.
use serde::Deserialize;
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
        if !normalized.is_empty() && !private(&normalized) && seen.insert(normalized.clone()) {
            selected.push((normalized, index));
        }
    }
    json!({"request":request.map(|(_,i)|i),"fields":selected,"width":512})
}

const ITEMS: usize = 32;
const BYTES: usize = 16 * 1024;
const PRIVATE: &[&str] = &[
    "authorization",
    "cookie",
    "cookie2",
    "apikey",
    "password",
    "secret",
    "token",
    "signature",
    "credential",
    "credentials",
    "sessionid",
    "accesskey",
    "privatekey",
];

fn private(name: &str) -> bool {
    let compact = name.replace(['-', '_', '.', ' '], "").to_ascii_lowercase();
    PRIVATE.iter().any(|suffix| compact.ends_with(suffix))
}

// The host uses the same exclusions before touching private SDK values.
// Bound the entire walk, including empty containers and repeated references.
pub(super) fn policy() -> Value {
    json!({"items":ITEMS, "chars":256, "nodes":8192, "depth":6, "private":PRIVATE})
}

// Only opaque slot numbers and compact JSON byte counts cross the pipe.
// A null inside an array keeps its position. Empty properties disappear.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Node {
    Scalar(usize, usize),
    Null,
    List(Vec<Node>),
    Map(Vec<(usize, usize, Node)>),
}

struct Projection {
    size: usize,
    plan: Value,
    empty: bool,
}

fn project(node: Node, root: bool, cap: usize) -> Projection {
    match node {
        Node::Null => Projection {
            size: 4,
            plan: Value::Null,
            empty: true,
        },
        Node::Scalar(slot, width) => Projection {
            size: width,
            plan: json!(slot),
            empty: false,
        },
        Node::List(nodes) => {
            let mut plans = Vec::new();
            let mut size = 2usize;
            for node in nodes.into_iter().take(ITEMS) {
                let child = project(node, false, cap);
                size = size
                    .saturating_add(child.size)
                    .saturating_add(usize::from(!plans.is_empty()));
                plans.push(child.plan);
            }
            Projection {
                size,
                empty: plans.is_empty(),
                plan: Value::Array(plans),
            }
        }
        Node::Map(nodes) => {
            let mut fields = Vec::new();
            let mut sizes = Vec::new();
            let mut size = 2usize;
            for (slot, width, node) in nodes {
                let child = project(node, false, cap);
                if child.empty {
                    continue;
                }
                size = size
                    .saturating_add(width)
                    .saturating_add(child.size)
                    .saturating_add(1 + usize::from(!fields.is_empty()));
                fields.push((slot, child.plan));
                sizes.push((width, child.size));
                if fields.len() == ITEMS {
                    break;
                }
            }
            let mut dropped = Vec::new();
            if root && size > cap {
                let (removed, named) = budget(sizes, cap);
                dropped.extend(removed.iter().take(named).map(|&i| fields[i].0));
                for i in removed {
                    fields[i].1 = Value::Null;
                }
                fields.retain(|(_, v)| !v.is_null());
            }
            Projection {
                size,
                empty: fields.is_empty() && dropped.is_empty(),
                plan: json!({"fields":fields,"dropped":dropped}),
            }
        }
    }
}

pub(super) fn details(root: Node) -> Value {
    if !matches!(root, Node::Map(_)) {
        return Value::Null;
    }
    let result = project(root, true, BYTES);
    if result.empty {
        Value::Null
    } else {
        result.plan
    }
}

// Counts include JSON quotes and escapes. Adding "_dropped" costs its key,
// colon, brackets, the encoded names and separating commas. If even the
// names cannot fit, truncate the list rather than exceeding the byte cap.
fn budget(sizes: Vec<(usize, usize)>, limit: usize) -> (Vec<usize>, usize) {
    let mut order: Vec<_> = (0..sizes.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(sizes[i].1));
    let mut used = 1u128
        + sizes
            .iter()
            .map(|&(k, v)| k as u128 + v as u128 + 2)
            .sum::<u128>();
    let cap = limit as u128;
    if used <= cap {
        return (vec![], 0);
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
    (removed, named)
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
            (vec![1], 1)
        );
        assert_eq!(budget(vec![(3, 1)], 7), (vec![], 0));
        assert_eq!(budget(vec![(3, 100)], 18).1, 1);
        assert_eq!(budget(vec![(3, 100)], 17).1, 0);
        assert_eq!(budget(vec![(3, 25), (3, 25)], 40).0, vec![0, 1]);
        let key = serde_json::to_vec("鍵\"").unwrap().len();
        for (cap, expected) in [
            (100, json!({"fields":[[2,3]],"dropped":[0]})),
            (16, json!({"fields":[],"dropped":[]})),
        ] {
            let mut entries = vec![(0, key, Node::Scalar(1, 202))];
            if cap == 100 {
                entries.push((2, 7, Node::Scalar(3, 1)));
            }
            assert_eq!(project(Node::Map(entries), true, cap).plan, expected);
        }
    }

    #[test]
    fn never_select_credential_fields() {
        for name in [
            "llm_provider-Set-Cookie",
            "Proxy_Authorization",
            "X-API-Key",
            "accessToken",
            "client.secret",
            "X-Amz-Security-Token",
        ] {
            assert!(private(name));
            assert_eq!(headers(vec![(name.into(), true)])["fields"], json!([]));
        }
        assert!(!private("input_tokens"));
    }

    #[test]
    fn omit_empty_properties_but_keep_list_positions_and_bound_fanout() {
        assert_eq!(details(Node::Null), Value::Null);
        assert_eq!(
            details(Node::Map(vec![(0, 4, Node::List(vec![]))])),
            Value::Null
        );
        let mut fields = vec![
            (0, 4, Node::Null),
            (1, 3, Node::Map(vec![])),
            (2, 3, Node::List(vec![Node::Null, Node::Scalar(3, 1)])),
        ];
        fields.extend((4..104).map(|i| (i, 4, Node::Scalar(i, 1))));
        let plan = details(Node::Map(fields));
        assert_eq!(plan["fields"][0], json!([2, [null, 3]]));
        assert_eq!(plan["fields"].as_array().unwrap().len(), ITEMS);
        let huge = Node::List((0..100).map(|i| Node::Scalar(i, 1000)).collect());
        assert_eq!(
            details(Node::Map(vec![(0, 7, Node::Scalar(1, 1)), (2, 6, huge)])),
            json!({"fields":[[0,1]],"dropped":[2]})
        );
    }
}
