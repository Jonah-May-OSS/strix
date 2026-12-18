//! Resolve model names against the application's local LiteLLM price catalog.
//! No requests, token counts or provider credentials are needed.
use crate::Result;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Deserialize)]
struct Entry(String, Value, Value, Value);

struct Catalog {
    key: String,
    exact: HashMap<String, String>,
    suffix: HashMap<String, String>,
}

fn equivalent(a: &Value, b: &Value) -> bool {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

fn normalize(model: &str) -> &str {
    let name = model.trim();
    ["litellm/", "any-llm/", "openai/"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .unwrap_or(name)
}

impl Catalog {
    fn new(key: String, mut entries: Vec<Entry>) -> Self {
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut exact = HashMap::new();
        // A suffix is usable only if every matching provider has the same rates.
        // Sorting once makes the first match deterministic, including nested names.
        let mut matches: HashMap<&str, Option<&Entry>> = HashMap::new();
        for entry @ Entry(name, provider, _, _) in &entries {
            if name.contains('/') {
                exact.insert(name.clone(), name.clone());
            } else if let Some(provider) = provider.as_str().filter(|p| !p.is_empty()) {
                exact.insert(name.clone(), format!("{provider}/{name}"));
            }
            for (pos, _) in name.match_indices('/') {
                matches
                    .entry(&name[pos + 1..])
                    .and_modify(|first| {
                        if let Some(old) = first {
                            if !equivalent(&old.2, &entry.2) || !equivalent(&old.3, &entry.3) {
                                *first = None;
                            }
                        }
                    })
                    .or_insert(Some(entry));
            }
        }
        let suffix = matches
            .into_iter()
            .filter_map(|(name, entry)| Some((name.to_owned(), entry?.0.clone())))
            .collect();
        Self { key, exact, suffix }
    }

    fn resolve(&self, model: &str) -> Option<&str> {
        let name = normalize(model);
        if name.is_empty() {
            return None;
        }
        self.exact
            .get(name)
            .or_else(|| self.suffix.get(name))
            .or_else(|| self.suffix.get(name.rsplit_once('/')?.1))
            .map(String::as_str)
    }

    fn candidates(&self, query: &Query) -> Vec<&str> {
        let model = if query.ledger {
            normalize(&query.model)
        } else {
            &query.model
        };
        let mut names = Vec::with_capacity(3);
        // The gateway, routed name and bare alias may resolve to the same SDK key.
        let mut push = |name: &str| {
            if let Some(key) = self.resolve(name) {
                if !names.contains(&key) {
                    names.push(key);
                }
            }
        };
        if let Some(provider) = query.provider.as_deref().filter(|s| !s.is_empty()) {
            let prefix = format!("{provider}/");
            if !model.starts_with(&prefix) {
                push(&format!("{prefix}{model}"));
            }
        }
        push(model);
        if let Some((_, bare)) = model.rsplit_once('/') {
            push(bare);
        }
        names
    }
}

#[derive(Deserialize)]
struct Query {
    key: String,
    model: String,
    provider: Option<String>,
    ledger: bool,
    entries: Option<Vec<Entry>>,
}

#[derive(Default)]
pub(super) struct Resolver(Option<Catalog>);

impl Resolver {
    pub(super) fn lookup(&mut self, input: &str) -> Result<Option<Vec<&str>>> {
        let mut query: Query = serde_json::from_str(input)?;
        if let Some(entries) = query.entries.take() {
            self.0 = Some(Catalog::new(query.key.clone(), entries));
        }
        // Null asks for a compact snapshot after a restart or catalog change.
        Ok(self
            .0
            .as_ref()
            .filter(|c| c.key == query.key)
            .map(|c| c.candidates(&query)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn catalog(entries: Value) -> Catalog {
        Catalog::new("test".into(), serde_json::from_value(entries).unwrap())
    }

    #[test]
    fn resolves_common_bare_qualified_and_wrapped_names() {
        let prices = catalog(json!([
            ["deepseek-v4-flash", "deepseek", 1, 2],
            ["z/grok-4.20-reasoning", null, 1, 2.0],
            ["a/grok-4.20-reasoning", null, 1.0, 2],
            ["minimax/MiniMax-M3", null, 1, 2],
            ["other/MiniMax-M3", null, 2, 3]
        ]));
        for prefix in ["", "openai/", "any-llm/", "litellm/"] {
            assert_eq!(
                prices.resolve(&format!(" {prefix}deepseek-v4-flash ")),
                Some("deepseek/deepseek-v4-flash")
            );
        }
        assert_eq!(
            prices.resolve("grok-4.20-reasoning"),
            Some("a/grok-4.20-reasoning")
        );
        assert_eq!(
            prices.resolve("minimax/MiniMax-M3"),
            Some("minimax/MiniMax-M3")
        );
        assert_eq!(prices.resolve("MiniMax-M3"), None);
        assert_eq!(prices.resolve("provider/not-a-real-model"), None);
        assert_eq!(prices.resolve("openai/"), None);
    }

    #[test]
    fn bare_entry_with_provider_wins_over_ambiguous_suffixes() {
        let prices = catalog(json!([
            ["example", "example-provider", 1, 2],
            ["provider-a/example", null, 1, 2],
            ["provider-b/example", null, 3, 4]
        ]));
        assert_eq!(prices.resolve("example"), Some("example-provider/example"));
    }

    #[test]
    fn nested_matches_precede_leaf_and_conflicting_rates_stay_ambiguous() {
        let prices = catalog(json!([
            ["a/group/example", null, 1, 2],
            ["b/example", null, 1, 3],
            ["c/example", null, 1, 2],
            ["a/unique", null, null, null]
        ]));
        assert_eq!(prices.resolve("example"), None);
        assert_eq!(prices.resolve("group/example"), Some("a/group/example"));
        assert_eq!(prices.resolve("elsewhere/unique"), Some("a/unique"));
    }

    #[test]
    fn callback_and_ledger_preserve_candidate_order_and_catalog_changes() -> Result<()> {
        let mut resolver = Resolver::default();
        let mut query =
            json!({"key":"one","model":"vendor/model","provider":"gateway","ledger":false});
        assert_eq!(resolver.lookup(&query.to_string())?, None);
        query["entries"] = json!([
            ["gateway/vendor/model", null, 1, 2],
            ["vendor/model", null, 3, 4],
            ["model", "bare", 5, 6]
        ]);
        assert_eq!(
            resolver.lookup(&query.to_string())?.unwrap(),
            ["gateway/vendor/model", "vendor/model", "bare/model"]
        );
        query["entries"] = Value::Null;
        query["ledger"] = json!(true);
        query["provider"] = Value::Null;
        query["model"] = json!("litellm/openai/vendor/model");
        assert_eq!(
            resolver.lookup(&query.to_string())?.unwrap(),
            ["vendor/model", "bare/model"]
        );
        query["key"] = json!("two");
        assert_eq!(resolver.lookup(&query.to_string())?, None);
        query["entries"] = json!([]);
        assert!(resolver.lookup(&query.to_string())?.unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn overlapping_aliases_produce_one_quote_per_key_in_priority_order() -> Result<()> {
        let mut resolver = Resolver::default();
        let query = json!({"key":"rates","model":"vendor/model","provider":"gateway",
            "ledger":false,"entries":[["vendor/model",null,1,2]]});
        assert_eq!(
            resolver.lookup(&query.to_string())?.unwrap(),
            ["vendor/model"]
        );
        let query = json!({"key":"new","model":"vendor/model","provider":"gateway",
            "ledger":false,"entries":[["gateway/vendor/model",null,1,2],
                ["vendor/model",null,1,2],["model","gateway/vendor",1,2]]});
        assert_eq!(
            resolver.lookup(&query.to_string())?.unwrap(),
            ["gateway/vendor/model", "vendor/model"]
        );
        Ok(())
    }
}
