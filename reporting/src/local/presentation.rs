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
    object: bool,
    string: bool,
    objects: Vec<String>,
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
        let mut kind = project
            .then_some(&schema["kind"])
            .cloned()
            .unwrap_or_default();
        let mut projection = schema["projection"].clone();
        let mut merge = Vec::new();
        if special == Some("integrations") && self.direct.is_none() {
            merge = ["integrations", "merge_accounts"]
                .into_iter()
                .filter_map(|key| self.collection(key).map(|r| r.0))
                .collect();
            if !merge.is_empty() {
                kind = json!(cloud::View::Integration);
                projection = cloud::View::Integration.fields();
            }
        }
        let (sections, footer) = match special {
            Some("credentials") => (
                super::accounts::sections(),
                Some("Use --json for the complete credential metadata."),
            ),
            Some("supply") => (
                json!([
                    {"title":"Supply-chain totals","key":"totals","view":"supply_chain_totals","single":true},
                    {"title":"Repositories","key":"repositories","view":"supply_chain_repositories",
                     "kind":cloud::View::Repositories,"replace":true,"projection":cloud::View::Repositories.fields(),
                     "hint":"Inspect one repository with `strix cloud repos supply-chain summary ID`."}
                ]),
                Some("Use --json for complete totals and repository records."),
            ),
            _ => (Value::Null, None),
        };
        let detail = schema["detail"]
            .as_str()
            .filter(|key| self.objects.iter().any(|name| name == key));
        let has_table = rows.is_some() || !merge.is_empty();
        let render = match special {
            Some("frequency") if rows.is_some() => "frequency",
            Some("analytics" | "frequency") if self.object => "analytics",
            Some("manifest") if self.object => "manifest",
            _ if self.object && sections.is_array() => "sections",
            _ if detail.is_some() => "envelope",
            _ if has_table => "table",
            _ if self.string => "text",
            _ if self.object => "detail",
            _ => "json",
        };
        let mut defaults = json!({});
        let mut presence = json!({});
        match view {
            "GET /webhooks/{webhookId}" => defaults["business_unit"] = json!("all organization"),
            "GET /chat/{chatId}" => presence["sandbox_api_url"] = json!("sandbox_attached"),
            _ => (),
        }
        json!({"render":render,"special":special,"sections":sections,"footer":footer,
            "defaults":defaults,"presence":presence,
            "activity":(render=="frequency").then_some(cloud::ACTIVITY_KEYS),
            "metric_depth":(render=="analytics").then_some(cloud::METRIC_DEPTH),
            "detail":schema["detail"],"slot":rows.map(|r|r.0),"merge":merge,
            "kind":kind,"projection":projection,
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
        let plan = tree.plan("GET /analytics/scan-frequency", &Value::Null);
        assert_eq!(plan["slot"], 1);
        assert_eq!(
            plan["activity"],
            json!(["count", "scans", "scan_count", "total", "value"])
        );
        assert!(plan["metric_depth"].is_null());
        assert_eq!(tree.plan("unknown", &Value::Null)["slot"], Value::Null);
    }

    #[test]
    fn route_by_shape_and_keep_partial_envelopes_readable() {
        let record = node(json!({"object":true,"fields":[["chat",null]]}));
        let chat = "GET /chat/{chatId}";
        assert_eq!(record.plan(chat, &Value::Null)["render"], "detail");
        let wrapped = node(json!({"object":true,"objects":["chat"]})).plan(chat, &Value::Null);
        assert_eq!(wrapped["render"], "envelope");
        assert_eq!(
            wrapped["presence"],
            json!({"sandbox_api_url":"sandbox_attached"})
        );
        let overview = record.plan("GET /analytics/overview", &Value::Null);
        assert_eq!(overview["render"], "analytics");
        assert_eq!(overview["metric_depth"], 4);
        assert!(overview["activity"].is_null());
        assert_eq!(
            node(json!({"string":true})).plan(chat, &Value::Null)["render"],
            "text"
        );
        assert_eq!(node(json!({})).plan(chat, &Value::Null)["render"], "json");
    }

    #[test]
    fn integrations_merge_in_display_order_even_when_empty() {
        let plan =
            node(json!({"object":true,"fields":[["merge_accounts",[0,2]],["integrations",[1,0]]]}))
                .plan("GET /integrations", &Value::Null);
        assert_eq!(plan["render"], "table");
        assert_eq!(plan["merge"], json!([1, 0]));
        assert_eq!(
            plan["projection"],
            json!({"account_login":true,"account_email":true})
        );
    }

    #[test]
    fn trace_and_repository_views_have_bounded_inputs() {
        let plan = node(json!({"fields":[["steps",[0,1]]]}))
            .plan("GET /scans/{scanId}/trace", &Value::Null);
        assert_eq!(plan["projection"]["args"], "shape");
        assert_eq!(plan["projection"]["result"], "shape");
        assert!(plan["projection"]["finding"].get("description").is_none());
        let summary = node(json!({"object":true})).plan("GET /supply-chain/summary", &Value::Null);
        assert_eq!(summary["render"], "sections");
        assert!(summary["sections"][1]["projection"]["repository"]
            .get("organization_id")
            .is_none());
    }
}
