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

pub fn sections(saved: &Value) -> String {
    let mut out = String::new();
    for (key, title) in [
        ("executive_summary", "Executive Summary"),
        ("methodology", "Methodology"),
        ("technical_analysis", "Technical Analysis"),
        ("recommendations", "Recommendations"),
    ] {
        let body = text(&saved[key]);
        if !out.is_empty() {
            out.push('\n');
        }
        writeln!(out, "# {title}\n\n{}", body.trim()).unwrap();
    }
    out
}

pub fn timestamp(at: time::OffsetDateTime) -> crate::Result<String> {
    let format =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second] UTC");
    Ok(at.to_offset(time::UtcOffset::UTC).format(format)?)
}

pub fn executive(body: &str, at: time::OffsetDateTime) -> crate::Result<String> {
    let stamp = timestamp(at)?;
    Ok(format!(
        "# Security Penetration Test Report\n\n**Generated:** {stamp}\n\n{body}\n"
    ))
}

pub fn split_code(code: &str) -> (&str, &str) {
    let Some((first, rest)) = code.trim().split_once('\n') else {
        return ("text", code);
    };
    let n = first.bytes().take_while(|c| *c == b'`').count();
    if n >= 3 {
        if let Some((body, last)) = rest.rsplit_once('\n') {
            if last.trim() == &first[..n] {
                let lang = first[n..]
                    .split_whitespace()
                    .next()
                    .filter(|s| {
                        s.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"-_+.#".contains(&c))
                    })
                    .unwrap_or("text");
                return (lang, body.trim_end_matches('\r'));
            }
        }
    }
    ("text", code)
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
            let (language, body) = split_code(code);
            block(&mut md, body, language);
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn executive_uses_utc_and_preserves_body() {
        assert_eq!(sections(&json!({"executive_summary":"  Review ","methodology":"Sample","technical_analysis":"Analysis","recommendations":"Archive"})), "# Executive Summary\n\nReview\n\n# Methodology\n\nSample\n\n# Technical Analysis\n\nAnalysis\n\n# Recommendations\n\nArchive\n");
        let at = time::macros::datetime!(2026-12-16 06:00:00 -06:00);
        assert_eq!(executive("Inventory complete.",at).unwrap(),"# Security Penetration Test Report\n\n**Generated:** 2026-12-16 12:00:00 UTC\n\nInventory complete.\n");
    }

    #[test]
    fn stored_code_preserves_explicit_language_and_body() {
        for (source, lang, body) in [
            ("```python\nx = 1\n```", "python", "x = 1"),
            ("```python title=app.py\nx = 1\n```", "python", "x = 1"),
            ("```python\r\nx = 1\r\n```", "python", "x = 1"),
            ("```bash\nhello\n```", "bash", "hello"),
            ("```http\nexample\n```", "http", "example"),
            ("```\nplain\n```", "text", "plain"),
            ("x = 1", "text", "x = 1"),
            ("```\nx\n````", "text", "```\nx\n````"),
        ] {
            assert_eq!(split_code(source), (lang, body));
            let md = markdown(&json!({"poc_script_code":source})).unwrap();
            let mark = fence(body);
            assert!(md.contains(&format!("{mark}{lang}\n{body}\n{mark}")));
        }
        assert_eq!(fence("plain"), "```");
        let literal = "row\n```\n## Literal";
        let md=markdown(&json!({"poc_script_code":literal,"code_locations":[{"file":"sample","snippet":literal}]})).unwrap();
        for language in ["text", ""] {
            assert!(md.contains(&format!("````{language}\n{literal}\n````")));
        }
    }

    #[test]
    fn finding_sections_metadata_and_confidence() {
        let row = json!({"title":"Inventory","severity":"high","description":"Record","impact":"Retention","technical_analysis":"Review","poc_description":"Saved example","remediation_steps":"Archive","endpoint":"/catalog","dependency_metadata":{"package_name":"sample","package_ecosystem":"npm","installed_version":"1","fixed_version":"2"},"cwe":"CWE-1","fix_effort":"trivial","evidence":"Excerpt","assumptions":"Confirmed","confidence":"medium","counterevidence":"Exceptions","confidence_rationale":"Partial data","severity_change_conditions":"Review dates","fix_verification":"Pending"});
        let md = markdown(&row).unwrap();
        for expected in [
            "# Inventory",
            "**Severity:** HIGH",
            "## Description",
            "## Impact",
            "## Technical Analysis",
            "## Proof of Concept",
            "## Remediation",
            "**Endpoint:** /catalog",
            "**Package:** sample",
            "**Ecosystem:** npm",
            "**Installed Version:** 1",
            "**Fixed Version:** 2",
            "**CWE:** CWE-1",
            "**Fix Effort:** Trivial",
            "## Evidence",
            "## Assumptions",
            "**Confidence:** Medium",
            "## Counterevidence",
            "Exceptions",
            "## Confidence Rationale",
            "## What Would Change This Severity",
            "## Fix Verification",
        ] {
            assert!(md.contains(expected), "{expected}");
        }
    }
}
