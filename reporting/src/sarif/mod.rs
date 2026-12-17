//! SARIF 2.1.0 serialization for supplied report records. No repository access.
mod taxonomy;
use crate::Result;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{Read, Write},
};

fn field<'a>(row: &'a Value, key: &str) -> Option<&'a str> {
    row[key].as_str().map(str::trim).filter(|s| !s.is_empty())
}
fn copy_fields(source: &Value, target: &mut Value, keys: &[&str]) {
    for key in keys {
        if !source[key].is_null() && source[key] != "" {
            target[key] = source[key].clone();
        }
    }
}
fn digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}
fn slug(s: &str) -> String {
    let text = s
        .split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_lowercase();
    if text.is_empty() {
        "strix-finding".into()
    } else {
        text
    }
}
fn rule_id(row: &Value) -> String {
    let number = digits(field(row, "cwe").unwrap_or_default());
    if !number.is_empty() {
        return format!("CWE-{number}");
    }
    field(row, "cve")
        .or_else(|| field(row, "id"))
        .map(str::to_owned)
        .unwrap_or_else(|| slug(field(row, "title").unwrap_or_default()))
}

fn tags(row: &Value, id: &str) -> Vec<String> {
    let mut tags = vec!["security".to_owned()];
    if id.starts_with("CWE-") {
        tags.push(id.to_owned())
    }
    if let Some(cve) = field(row, "cve") {
        if !tags.iter().any(|t| t == cve) {
            tags.push(cve.to_owned());
        }
    }
    let number = digits(
        &row["cwe"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| row["cwe"].to_string()),
    );
    let legs = taxonomy::STRIDE
        .iter()
        .find(|(k, _)| *k == number)
        .map(|(_, v)| *v)
        .unwrap_or(&["T", "I"]);
    tags.extend(legs.iter().map(|leg| format!("stride:{leg}")));
    tags
}

fn severity(row: &Value) -> (&'static str, String) {
    let (level, score) = match field(row, "severity")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" => ("error", "9.5"),
        "high" => ("error", "8.0"),
        "medium" => ("warning", "5.5"),
        "low" => ("note", "3.0"),
        _ => ("note", "1.0"),
    };
    let cvss = row["cvss"]
        .as_f64()
        .or_else(|| field(row, "cvss")?.parse().ok())
        .filter(|n| n.is_finite());
    (
        level,
        cvss.map(|n| format!("{n:.1}"))
            .unwrap_or_else(|| score.into()),
    )
}

fn rule(row: &Value, id: &str) -> Value {
    let title = field(row, "title").unwrap_or(id);
    let description = field(row, "description").unwrap_or(title);
    let mut help = ["description", "impact", "remediation_steps"]
        .iter()
        .filter_map(|key| field(row, key))
        .collect::<Vec<_>>()
        .join("\n\n");
    if help.is_empty() {
        help = description.into()
    }
    let (level, score) = severity(row);
    let mut rule = json!({"id":id,"name":title,"shortDescription":{"text":title},"fullDescription":{"text":description},
      "defaultConfiguration":{"level":level},"help":{"text":help,"markdown":help},
      "properties":{"security-severity":score,"tags":tags(row,id)}});
    if let Some(n) = id.strip_prefix("CWE-") {
        rule["helpUri"] = json!(format!("https://cwe.mitre.org/data/definitions/{n}.html"));
    }
    rule
}

fn relative_path(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let parts: Vec<_> = normalized
        .split('/')
        .filter(|s| !matches!(*s, "" | "."))
        .collect();
    if normalized.starts_with('/') || parts.first()?.contains(':') || parts.contains(&"..") {
        return None;
    }
    Some(parts.join("/"))
}
#[derive(Default)]
struct Locations {
    items: Vec<Value>,
    changes: Vec<Value>,
    synthetic: bool,
    dropped: usize,
}
impl Locations {
    fn new(row: &Value) -> Self {
        let mut result = Self::default();
        for loc in row["code_locations"].as_array().into_iter().flatten() {
            let Some(uri) = field(loc, "file").and_then(relative_path) else {
                result.dropped += 1;
                continue;
            };
            let Some(start) = loc["start_line"].as_u64().filter(|&x| x > 0) else {
                result.dropped += 1;
                continue;
            };
            let mut region = json!({"startLine":start});
            if let Some(end) = loc["end_line"].as_u64().filter(|&x| x >= start) {
                region["endLine"] = json!(end);
            }
            if let (Some(_), Some(after)) = (field(loc, "fix_before"), field(loc, "fix_after")) {
                result.changes.push(json!({"artifactLocation":{"uri":uri},"replacements":[{"deletedRegion":region,"insertedContent":{"text":after}}]}));
            }
            if let Some(snippet) = field(loc, "snippet") {
                region["snippet"] = json!({"text":snippet});
            }
            let mut entry =
                json!({"physicalLocation":{"artifactLocation":{"uri":uri},"region":region}});
            if let Some(label) = field(loc, "label") {
                entry["message"] = json!({"text":label});
            }
            result.items.push(entry);
        }
        result.synthetic = result.items.is_empty();
        if result.synthetic {
            result
                .items
                .push(json!({"physicalLocation":{"artifactLocation":{"uri":"SECURITY.md"}}}));
        }
        let logical = field(row, "endpoint").map(|s| (s, "endpoint")).or_else(|| {
            if result.synthetic {
                field(row, "target")
                    .or_else(|| field(row, "title"))
                    .map(|s| (s, "resource"))
            } else {
                None
            }
        });
        if let Some((name, kind)) = logical {
            result
                .items
                .push(json!({"logicalLocations":[{"fullyQualifiedName":name,"kind":kind}]}));
        }
        result
    }
}

fn keyword(title: &str) -> String {
    let lower = title.to_lowercase();
    if let Some(known) = taxonomy::KEYWORDS.iter().find(|s| lower.contains(**s)) {
        return known.to_string();
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .take(5)
        .collect::<Vec<_>>()
        .join(" ")
}
fn hash(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
fn fingerprint(row: &Value, id: &str, loc: &Locations, class: &str) -> String {
    let primary = &loc.items[0]["physicalLocation"];
    let uri = primary["artifactLocation"]["uri"].as_str().unwrap();
    let mut parts = vec![format!("rule:{id}"), format!("uri:{uri}")];
    if let Some(line) = primary["region"]["startLine"].as_u64() {
        parts.push(format!("line:{line}"));
    }
    let route = format!(
        "{} {}",
        field(row, "method").unwrap_or_default().to_uppercase(),
        field(row, "endpoint").unwrap_or_default()
    );
    if !route.trim().is_empty() {
        parts.push(format!("route:{}", route.trim()));
    }
    if loc.synthetic && field(row, "title").is_some() {
        parts.push(format!("synth_class:{class}"));
    }
    hash(&parts.join("|"))
}
fn finding(row: &Value, id: &str, index: usize, loc: Locations) -> Value {
    let title = field(row, "title").unwrap_or(id);
    let message = field(row, "description")
        .map(|desc| format!("{title}\n\n{desc}"))
        .unwrap_or_else(|| title.into());
    let (level, score) = severity(row);
    let class = keyword(field(row, "title").unwrap_or_default());
    let mut props = json!({"security-severity":score});
    if !class.is_empty() {
        props["strix_vuln_class_hash"] = json!(hash(&format!("rule:{id}|class:{class}")));
    }
    if loc.synthetic {
        props["synthetic_location"] = json!(true);
    }
    let mut meta = json!({});
    copy_fields(
        row,
        &mut meta,
        &[
            "id",
            "severity",
            "cvss",
            "timestamp",
            "target",
            "endpoint",
            "method",
            "cve",
            "cwe",
            "impact",
            "technical_analysis",
            "remediation_steps",
            "counterevidence",
            "confidence",
            "confidence_rationale",
            "severity_change_conditions",
            "fix_verification",
        ],
    );
    if row["dependency_metadata"]
        .as_object()
        .is_some_and(|m| !m.is_empty())
    {
        meta["dependency_metadata"] = row["dependency_metadata"].clone();
    }
    if let Some(note) = field(row, "poc_description") {
        meta["poc"]["description"] = json!(note);
    }
    if field(row, "poc_script_code").is_some() {
        meta["poc"]["script_available"] = json!(true);
    }
    if meta != json!({}) {
        props["strix"] = meta;
    }
    let fp = fingerprint(row, id, &loc, &class);
    let mut result = json!({"ruleId":id,"ruleIndex":index,"level":level,"message":{"text":message},"properties":props,"partialFingerprints":{"primaryLocationLineHash":fp}});
    result["locations"] = Value::Array(loc.items);
    if !loc.changes.is_empty() {
        let mut fix = json!({"artifactChanges":loc.changes});
        if let Some(text) = field(row, "remediation_steps") {
            fix["description"] = json!({"text":text,"markdown":text});
        }
        result["fixes"] = json!([fix]);
    }
    result
}

#[derive(Default)]
struct Document {
    rules: Vec<Value>,
    indexes: HashMap<String, usize>,
    results: Vec<Value>,
}
impl Document {
    fn register(&mut self, id: &str, make: impl FnOnce() -> Value) -> usize {
        *self.indexes.entry(id.to_owned()).or_insert_with(|| {
            self.rules.push(make());
            self.rules.len() - 1
        })
    }
    fn coverage(&mut self, coverage: &Value) -> Value {
        for entry in coverage["entries"].as_array().into_iter().flatten() {
            let kind = match entry["outcome"].as_str() {
                Some("no_issue_found" | "ruled_out") => "pass",
                Some("not_applicable") => "notApplicable",
                Some("needs_follow_up") => "open",
                _ => continue,
            };
            let area = field(entry, "risk_area").unwrap_or("unspecified risk");
            let id = format!(
                "strix-coverage/{}",
                slug(entry["risk_area"].as_str().unwrap_or_default())
            );
            let index=self.register(&id,||{
                let description=format!("Coverage of {area} across the assessed attack surface.");
                json!({"id":id,"name":area,"shortDescription":{"text":format!("Coverage: {area}")},"fullDescription":{"text":description},
                    "defaultConfiguration":{"level":"none"},"help":{"text":description,"markdown":description},"properties":{"tags":["coverage"]}})
            });
            let surface = field(entry, "surface").unwrap_or("unspecified surface");
            let label =
                field(entry, "outcome_label").unwrap_or_else(|| entry["outcome"].as_str().unwrap());
            let mut message = format!("{area} — {label}: {surface}");
            if let Some(evidence) = field(entry, "evidence") {
                message.push_str("\n\n");
                message.push_str(evidence);
            }
            let metadata = json!({"coverage_outcome":entry["outcome"],"risk_area":area,"surface":surface,"recorded_by":entry.get("recorded_by").unwrap_or(&json!("")),"source":entry.get("source").unwrap_or(&json!("agent_reported"))});
            self.results.push(json!({"ruleId":id,"ruleIndex":index,"kind":kind,"level":"none","message":{"text":message},
                "locations":[{"logicalLocations":[{"fullyQualifiedName":surface}]}],"properties":{"strix":metadata}}));
        }
        let completeness = &coverage["completeness"];
        let mut status =
            json!({"executionSuccessful":completeness["complete"].as_bool().unwrap_or(true)});
        if let Some(notes) = completeness["caveats"].as_array().filter(|a| !a.is_empty()) {
            status["toolExecutionNotifications"] = Value::Array(
                notes
                    .iter()
                    .map(|n| json!({"level":"warning","message":{"text":crate::render::text(n)}}))
                    .collect(),
            );
        }
        status
    }
}

fn provenance(run: &mut Value, ctx: &Value) {
    if let Some(name) = field(ctx, "repositoryFullName") {
        run["automationDetails"] = json!({"id":format!("strix/{name}")});
    }
    if let Some(uri) = field(ctx, "repositoryUri") {
        let mut info = json!({"repositoryUri":uri});
        for (key, dest) in [("commitSha", "revisionId"), ("branch", "branch")] {
            if let Some(value) = field(ctx, key) {
                info[dest] = json!(value);
            }
        }
        run["versionControlProvenance"] = json!([info]);
    }
    for (key, dest) in [
        ("repositoryFullName", "repository"),
        ("commitSha", "commit_sha"),
        ("ref", "ref"),
    ] {
        if let Some(value) = field(ctx, key) {
            run["properties"][dest] = json!(value);
        }
    }
}

pub(super) fn build(input: &Value) -> Result<Value> {
    let mut doc = Document::default();
    let mut synthetic = 0;
    let mut dropped = vec![];
    let mut count = 0;
    for row in input["reports"]
        .as_array()
        .ok_or("expected reports array")?
    {
        if !row.is_object() {
            return Err("expected report object".into());
        }
        let id = rule_id(row);
        let index = doc.register(&id, || rule(row, &id));
        let loc = Locations::new(row);
        if loc.synthetic {
            synthetic += 1;
        }
        if loc.dropped > 0 {
            count += loc.dropped;
            let mut summary = json!({"droppedLocationCount":loc.dropped});
            copy_fields(row, &mut summary, &["id", "title"]);
            dropped.push(summary);
        }
        doc.results.push(finding(row, &id, index, loc));
    }
    let mut run = json!({"tool":{"driver":{"name":"Strix","informationUri":"https://strix.ai"}}});
    if let Some(version) = field(input, "tool_version") {
        run["tool"]["driver"]["version"] = json!(version);
    }
    if input["coverage"].as_object().is_some_and(|m| !m.is_empty()) {
        run["invocations"] = json!([doc.coverage(&input["coverage"])]);
    }
    if synthetic > 0 {
        run["properties"]["syntheticLocationCount"] = json!(synthetic);
    }
    if count > 0 {
        run["properties"]["droppedUnsafeLocationCount"] = json!(count);
        run["properties"]["droppedUnsafeLocationFindings"] = Value::Array(dropped);
    }
    provenance(&mut run, &input["repository_context"]);
    run["tool"]["driver"]["rules"] = Value::Array(doc.rules);
    run["results"] = Value::Array(doc.results);
    let mut document =
        json!({"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json"});
    document["runs"] = Value::Array(vec![run]);
    Ok(document)
}

pub fn serialize(reader: impl Read, mut writer: impl Write) -> Result<()> {
    let input = serde_json::from_reader(reader)?;
    let document = build(&input)?;
    serde_json::to_writer_pretty(&mut writer, &document)?;
    writeln!(writer)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_archived_python_document() -> Result<()> {
        let fixture: Value = serde_json::from_str(include_str!("parity.json"))?;
        let doc = build(&fixture["input"])?;
        assert_eq!(doc, fixture["expected"]);
        assert!(!doc.to_string().contains("private"));
        Ok(())
    }
    #[test]
    fn stride_tags_are_rule_only_and_stable() -> Result<()> {
        for (raw, expected) in [
            ("CWE-306", "SE"),
            ("306", "SE"),
            ("cwe 306", "SE"),
            ("CWE306", "SE"),
            ("CWE-99999", "TI"),
            ("", "TI"),
            ("89", "T"),
            ("639", "E"),
            ("319", "I"),
            ("798", "S"),
            ("862", "E"),
        ] {
            let doc = build(&json!({"reports":[{"cwe":raw}]}))?;
            let run = &doc["runs"][0];
            let tags = run["tool"]["driver"]["rules"][0]["properties"]["tags"]
                .as_array()
                .unwrap();
            for leg in expected.chars() {
                assert!(tags.contains(&json!(format!("stride:{leg}"))), "{raw}");
            }
            if raw == "89" {
                assert!(!tags.contains(&json!("stride:S")));
            }
            if raw == "862" {
                assert!(!tags.contains(&json!("stride:T")));
            }
            assert!(run["results"][0]["properties"].get("tags").is_none());
        }
        for (_, legs) in taxonomy::STRIDE {
            assert!(legs
                .iter()
                .all(|leg| leg.len() == 1 && "STRIDE".contains(leg)));
        }
        Ok(())
    }
    #[test]
    fn normalizes_only_repository_paths() {
        assert_eq!(relative_path("src\\./a.rs").as_deref(), Some("src/a.rs"));
        for path in [
            "../a",
            "/abs",
            "C:\\file",
            "https://example.invalid",
            "a/../b",
            ".",
        ] {
            assert!(relative_path(path).is_none());
        }
    }
}

#[cfg(test)]
mod contracts;
