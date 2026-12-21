use serde_json::{json, Value};
pub const ID: &str = "vuln-0009";
pub const AUTHOR: &str = "aaaa1111";
pub fn filed() -> Value {
    json!({"id":ID,"title":"Directus 11.5.1 exposed on public host (in scope for CVE-2025-55746)",
            "severity":"medium","timestamp":"2026-01-01 00:00:00 UTC","description":"The banner reports a version affected by CVE-2025-55746.",
            "target":"https://cms.example.com","confidence":"low","evidence":"The version banner only.",
            "cvss":5.3,"finding_class":"dynamic","agent_id":AUTHOR})
}
