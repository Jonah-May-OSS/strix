use serde_json::{json, Value};
use std::fmt::Write;

fn clean(value: &Value) -> String {
    match value {
        Value::String(s) => s
            .chars()
            .filter(|c| *c == '\n' || !c.is_control())
            .collect::<String>()
            .trim()
            .to_owned(),
        Value::Number(n) => n.to_string(),
        Value::Array(a) => a.iter().map(clean).collect::<Vec<_>>().join("\n"),
        _ => String::new(),
    }
}

pub fn ticket(row: &super::Ticket, mode: &str) -> Result<Value, &'static str> {
    let title: String = clean(&row.title)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(240)
        .collect();
    if title.is_empty() {
        return Err("missing title");
    }
    let id = Value::String(row.id.clone().unwrap_or_default());
    let sections = [
        (&id, "Finding ID"),
        (&row.severity, "Severity"),
        (&row.cvss, "CVSS"),
        (&row.description, "Description"),
        (&row.impact, "Impact"),
        (&row.remediation_steps, "Remediation"),
    ]
    .into_iter()
    .map(|(value, label)| (label, clean(value)))
    .filter(|(_, s)| !s.is_empty());
    if mode == "github" {
        let body = sections
            .map(|(label, text)| format!("**{label}**\n\n    {}", text.replace('\n', "\n    ")))
            .collect::<Vec<_>>()
            .join("\n\n");
        return Ok(json!({"title":title,"body":body}));
    }
    let content:Vec<_>=sections.map(|(label,text)|json!({"type":"paragraph","content":[{"type":"text","text":format!("{label}: {text}")}]})).collect();
    Ok(
        json!({"fields":{"project":{"key":"DEMO"},"issuetype":{"name":"Task"},"summary":title,
        "description":{"type":"doc","version":1,"content":content}}}),
    )
}

pub fn markdown(row: &Value) -> Result<String, &'static str> {
    for k in [
        "poc_script_code",
        "poc_description",
        "code_locations",
        "update_history",
    ] {
        if !matches!(&row[k], Value::Null)
            && row[k].as_str() != Some("")
            && !row[k].as_array().is_some_and(Vec::is_empty)
        {
            return Err("rich evidence or history is outside the Markdown benchmark subset");
        }
    }
    let dep = &row["dependency_metadata"];
    let title = row["title"].as_str().unwrap_or("Untitled Vulnerability");
    let id = row["id"].as_str().unwrap_or("unknown");
    let severity = row["severity"].as_str().unwrap_or("unknown").to_uppercase();
    let found = row["timestamp"].as_str().unwrap_or("unknown");
    let mut md =
        format!("# {title}\n\n**ID:** {id}\n**Severity:** {severity}\n**Found:** {found}\n");
    for (label, value) in [
        ("Target", &row["target"]),
        ("Package", &dep["package_name"]),
        ("Ecosystem", &dep["package_ecosystem"]),
        ("Installed Version", &dep["installed_version"]),
        ("Fixed Version", &dep["fixed_version"]),
        ("Introduced By", &dep["introduced_by"]),
        ("Dependency Chain", &dep["dependency_path"]),
        ("Endpoint", &row["endpoint"]),
        ("Method", &row["method"]),
        ("CVE", &row["cve"]),
        ("CWE", &row["cwe"]),
        ("CVSS", &row["cvss"]),
        ("Advisory CVSS", &dep["advisory_cvss"]),
        ("Contextual CVSS Vector", &dep["contextual_cvss_vector"]),
        ("Confidence", &row["confidence"]),
        ("Fix Effort", &row["fix_effort"]),
    ] {
        if value.is_null()
            || value.as_str() == Some("")
            || value.as_f64() == Some(0.0)
            || (label == "Advisory CVSS" && value == &row["cvss"])
        {
            continue;
        }
        let mut s = if let Some(v) = value.as_str() {
            v.to_owned()
        } else if value.is_number() {
            value.to_string()
        } else {
            return Err("expected scalar metadata");
        };
        if label == "Confidence" || label == "Fix Effort" {
            s.make_ascii_lowercase();
            if let Some(first) = s.get_mut(..1) {
                first.make_ascii_uppercase();
            }
        }
        writeln!(md, "**{label}:** {s}").unwrap();
    }
    let desc = row["description"]
        .as_str()
        .filter(|v| !v.is_empty())
        .unwrap_or("No description provided.");
    writeln!(md, "\n## Description\n\n{desc}").unwrap();
    for (label, value) in [
        ("Evidence", &row["evidence"]),
        ("Impact", &row["impact"]),
        ("Counterevidence", &row["counterevidence"]),
        ("Confidence Rationale", &row["confidence_rationale"]),
        (
            "What Would Change This Severity",
            &row["severity_change_conditions"],
        ),
        ("Technical Analysis", &row["technical_analysis"]),
        ("Contextual CVSS", &dep["contextual_cvss_reasoning"]),
        ("Remediation", &row["remediation_steps"]),
        ("Fix Verification", &row["fix_verification"]),
        ("Assumptions", &row["assumptions"]),
    ] {
        if value.is_null() || value.as_str() == Some("") {
            continue;
        }
        let s = value
            .as_str()
            .ok_or("expected plain text Markdown section")?;
        writeln!(md, "\n## {label}\n\n{s}").unwrap();
    }
    Ok(md)
}
