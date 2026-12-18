//! Pick a human presentation from a response description. Rows, detail
//! records and nested fields are referenced by slot and remain in the host.
use super::{cloud, layout};
use serde::Deserialize;
use serde_json::{json, Value};

type Rows = (usize, usize);

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Node {
    direct: Option<Rows>,
    fields: Vec<(String, Option<Rows>)>,
    children: Vec<(String, Node)>,
    pages: Vec<Value>,
}

impl Node {
    fn wrapped(&self) -> impl Iterator<Item = &Self> {
        ["data", "result"].into_iter().filter_map(|key| {
            self.children
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, child)| child)
        })
    }

    fn collection(&self, key: &str) -> Option<Rows> {
        self.direct
            .or_else(|| self.fields.iter().find(|(k, _)| k == key)?.1)
    }

    fn records(&self) -> Option<Rows> {
        if let Some(rows) = self
            .direct
            .or_else(|| self.wrapped().find_map(Self::records))
        {
            return Some(rows);
        }
        let keys = self
            .fields
            .iter()
            .map(|(k, v)| (k.to_owned(), v.is_some()))
            .collect::<Vec<_>>();
        self.collection(layout::envelope(&keys)?)
    }

    fn frequency(&self) -> Option<Rows> {
        self.records().or_else(|| {
            // Prefer the first collection when series have equal length.
            self.children
                .iter()
                .filter_map(|(_, child)| child.frequency())
                .chain(self.fields.iter().filter_map(|(_, rows)| *rows))
                .max_by_key(|&(index, len)| (len, std::cmp::Reverse(index)))
        })
    }

    fn pagination(&self) -> Option<String> {
        self.pages
            .iter()
            .find_map(cloud::pagination)
            .or_else(|| self.wrapped().find_map(Self::pagination))
    }

    pub(super) fn plan(&self, view: &str, meta: &Value) -> Value {
        let schema = layout::view(view);
        let special = match view {
            "source_manifest" => Some("manifest"),
            "GET /analytics/scan-frequency" => Some("frequency"),
            "GET /analytics/overview" | "GET /analytics/stats" => Some("analytics"),
            "GET /supply-chain/summary" => Some("supply"),
            "GET /chat/{chatId}/credentials" => Some("credentials"),
            "GET /domains/{domainId}/test-users" => Some("users"),
            "GET /integrations" => Some("integrations"),
            _ => None,
        };
        let guidance = match view {
            "GET /scans" => Some("Inspect one scan with `strix cloud scans get ID`."),
            "GET /vulnerabilities" => Some("Inspect one finding with `strix cloud vulns get ID`."),
            "GET /pr-reviews" => Some("Use `strix cloud pr-reviews get ID` for one review."),
            _ => None,
        };
        let named = schema["list"]
            .as_str()
            .and_then(|name| self.collection(name));
        let rows = if special == Some("frequency") {
            self.frequency()
        } else {
            named.or_else(|| self.records())
        };
        let project = named.is_some() || schema["list"].is_null();
        let hint = project.then(|| layout::hint(view, meta)).flatten();
        json!({"special":special,"detail":schema["detail"],"slot":rows.map(|r|r.0),
            "kind":if project{&schema["kind"]}else{&Value::Null},
            "hint":hint,"guidance":guidance,"pagination":self.pagination(),
            "omit":if view=="GET /vulnerabilities"{vec!["scan_id"]}else{vec![]}})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node(data: Value) -> Node {
        serde_json::from_value(data).unwrap()
    }

    #[test]
    fn unambiguous_collections_include_empty_lists() {
        for (key, count) in [("scans", 2), ("scans", 0), ("docs", 1)] {
            let tree =
                node(json!({"fields":[[key,[0,count]],["total",null],["organization_id",null]]}));
            assert_eq!(tree.records(), Some((0, count)));
        }
        assert_eq!(node(json!({"fields":[["scans",null]]})).records(), None);
        assert_eq!(
            node(json!({"fields":[["docs",[0,1]],["scans",[1,2]]]})).records(),
            None
        );
    }

    #[test]
    fn nested_wrappers_prioritize_data_and_keep_pagination() {
        let tree = node(json!({"fields":[["items",[0,5]]],"children":[
            ["result",{"fields":[["items",[1,3]]]}],
            ["data",{"fields":[["docs",[2,1]]],"pages":[{"total":0,"page":1,"total_pages":1}]}]
        ]}));
        let plan = tree.plan("GET /vulnerabilities", &Value::Null);
        assert_eq!(plan["slot"], 2);
        assert_eq!(plan["kind"], "location");
        assert_eq!(plan["pagination"], "0 total.");
        assert_eq!(plan["omit"], json!(["scan_id"]));
    }

    #[test]
    fn named_views_and_frequency_use_different_selection_rules() {
        let tree = node(json!({"fields":[["schedules",[0,1]],["series",[1,4]],["other",[2,4]]]}));
        assert_eq!(tree.plan("GET /schedules", &Value::Null)["slot"], 0);
        assert_eq!(
            tree.plan("GET /analytics/scan-frequency", &Value::Null)["slot"],
            1
        );
        assert_eq!(tree.plan("unknown", &Value::Null)["slot"], Value::Null);
    }
}
