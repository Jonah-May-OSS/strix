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

pub fn ticket(row: &crate::rows::Ticket, options: &crate::Options) -> Result<Value, &'static str> {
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
    if options.mode == "github" {
        let body = sections
            .map(|(label, text)| format!("**{label}**\n\n    {}", text.replace('\n', "\n    ")))
            .collect::<Vec<_>>()
            .join("\n\n");
        return Ok(json!({"title":title,"body":body}));
    }
    let content:Vec<_>=sections.map(|(label,text)|{
        json!({"type":"paragraph","content":[{"type":"text","text":format!("{label}: {text}")}]})
    }).collect();
    Ok(json!({"fields":{
        "project":{"key":options.project},"issuetype":{"name":options.issue_type},
        "summary":title,"description":{"type":"doc","version":1,"content":content}
    }}))
}

pub fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.to_owned(),
        Value::Array(items) => items.iter().map(text).collect::<Vec<_>>().join("\n"),
        _ => v.to_string(),
    }
}

fn fence(s: &str) -> String {
    let longest = s.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    "`".repeat(3.max(longest + 1))
}

fn block(out: &mut String, body: &str, lang: &str) {
    let mark = fence(body);
    writeln!(out, "{mark}{lang}\n{body}\n{mark}\n").unwrap();
}

fn locations(out: &mut String, row: &Value) -> Result<(), &'static str> {
    if !row["code_locations"].is_null() {
        let items = row["code_locations"]
            .as_array()
            .ok_or("expected code_locations array")?;
        if !items.is_empty() {
            out.push_str("\n## Code Analysis\n");
        }
        for (i, item) in items.iter().enumerate() {
            if !item.is_object() {
                return Err("invalid code location");
            }
            let path = item["file"].as_str().unwrap_or("unknown");
            let lines = match (item["start_line"].as_u64(), item["end_line"].as_u64()) {
                (Some(a), Some(b)) if b > a => format!(" (lines {a}-{b})"),
                (Some(a), _) => format!(" (line {a})"),
                _ => String::new(),
            };
            writeln!(
                out,
                "\n**Location {}:** `{}`{}",
                i + 1,
                path.replace('`', "&#96;"),
                lines
            )
            .unwrap();
            if let Some(label) = item["label"].as_str() {
                writeln!(out, "{label}").unwrap();
            }
            if let Some(snippet) = item["snippet"].as_str() {
                block(out, snippet, "");
            }
            let mut change = String::new();
            for (key, sign) in [("fix_before", "-"), ("fix_after", "+")] {
                if let Some(body) = item[key].as_str() {
                    for line in body.lines() {
                        writeln!(change, "{sign} {line}").unwrap();
                    }
                }
            }
            if !change.is_empty() {
                out.push_str("\n**Suggested Fix:**\n\n");
                block(out, change.trim_end_matches('\n'), "diff");
            }
        }
    }
    Ok(())
}

pub struct Revision<'a> {
    pub timestamp: &'a str,
    pub summary: String,
    pub details: Vec<(&'static str, String)>,
}

pub fn revisions(v: &Value) -> Result<Vec<Revision<'_>>, &'static str> {
    if v.is_null() {
        return Ok(Vec::new());
    }
    let items = v.as_array().ok_or("expected update_history array")?;
    items
        .iter()
        .map(|item| {
            if !item.is_object() {
                return Err("invalid history entry");
            }
            let author = item["agent_name"]
                .as_str()
                .or(item["agent_id"].as_str())
                .unwrap_or("an agent");
            let fields = text(&item["fields"]).replace('\n', ", ");
            let details = [
                ("dropped_fields", "Dropped as superseded"),
                ("previous_severity", "Previous severity"),
                ("previous_cvss", "Previous CVSS"),
                ("previous_confidence", "Previous confidence"),
                ("reason", "Reason"),
            ]
            .into_iter()
            .filter_map(|(key, label)| {
                let value = text(&item[key]);
                (!value.is_empty()).then(|| (label, value.replace('\n', ", ")))
            })
            .collect();
            Ok(Revision {
                timestamp: item["timestamp"].as_str().unwrap_or("unknown"),
                summary: format!("{author} updated: {fields}"),
                details,
            })
        })
        .collect()
}

pub fn markdown(row: &Value) -> Result<String, &'static str> {
    let mut md = finding_body(row, &text(&row["poc_script_code"]))?;
    let entries = revisions(&row["update_history"])?;
    if !entries.is_empty() {
        md.push_str("\n## Update History\n");
    }
    for entry in entries {
        writeln!(md, "\n**{}** — {}", entry.timestamp, entry.summary).unwrap();
        for (label, value) in entry.details {
            writeln!(md, "  {label}: {value}").unwrap();
        }
    }
    Ok(md)
}

pub fn finding_body(row: &Value, code: &str) -> Result<String, &'static str> {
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
        let mut s = if value.is_array() {
            text(value).replace('\n', ", ")
        } else if let Some(v) = value.as_str() {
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
    ] {
        let s = text(value);
        if !s.is_empty() {
            writeln!(md, "\n## {label}\n\n{s}").unwrap();
        }
    }
    let note = text(&row["poc_description"]);
    if !note.is_empty() || !code.is_empty() {
        md.push_str("\n## Proof of Concept\n\n");
        if !note.is_empty() {
            writeln!(md, "{note}\n").unwrap();
        }
        if !code.is_empty() {
            block(&mut md, code, "text");
        }
    }
    locations(&mut md, row)?;
    for (label, key) in [
        ("Remediation", "remediation_steps"),
        ("Fix Verification", "fix_verification"),
        ("Assumptions", "assumptions"),
    ] {
        let s = text(&row[key]);
        if !s.is_empty() {
            writeln!(md, "\n## {label}\n\n{s}").unwrap();
        }
    }
    Ok(md)
}
