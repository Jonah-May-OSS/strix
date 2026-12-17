use crate::{
    render::{markdown, text},
    Result,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{borrow::Cow, fmt, io::Write};

pub fn begin(mode: &str, w: &mut impl Write) -> Result<()> {
    let head = match mode {
        "html" => include_str!("report.html"),
        "csv" => "id,title,severity,timestamp,cvss,target,remediation_steps\r\n",
        "json" => "[",
        "sarif" => {
            r#"{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"Strix"}},"results":["#
        }
        _ => "",
    };
    w.write_all(head.as_bytes())?;
    Ok(())
}

pub fn record(
    mode: &str,
    w: &mut impl Write,
    row: &Value,
    first: bool,
    level: usize,
) -> Result<()> {
    if !first && matches!(mode, "json" | "sarif") {
        w.write_all(b",")?;
    }
    match mode {
        "json" => serde_json::to_writer(w, row)?,
        "sarif" => serde_json::to_writer(w, &sarif(row, level))?,
        "csv" => {
            for (i, key) in [
                "id",
                "title",
                "severity",
                "timestamp",
                "cvss",
                "target",
                "remediation_steps",
            ]
            .iter()
            .enumerate()
            {
                if i != 0 {
                    w.write_all(b",")?;
                }
                write!(w, "{}", Csv(&cell(&row[*key])))?;
            }
            w.write_all(b"\r\n")?;
        }
        "markdown" => {
            if !first {
                w.write_all(b"\n")?;
            }
            w.write_all(markdown(row)?.as_bytes())?;
        }
        "html" => html(w, row, level)?,
        _ => unreachable!(),
    }
    Ok(())
}

pub fn finish(mode: &str, w: &mut impl Write, counts: [u64; 4]) -> Result<()> {
    match mode {
        "json" => w.write_all(b"]")?,
        "sarif" => w.write_all(b"]}]}")?,
        "html" => {
            let total = counts.iter().sum::<u64>();
            if total == 0 {
                w.write_all(b"<article>No findings recorded in this file.</article>")?;
            }
            write!(w,"</main><section aria-label=\"Finding counts\"><div><strong>{total}</strong>Total</div>")?;
            for (index, label) in ["Critical", "High", "Medium", "Low + other"]
                .iter()
                .enumerate()
            {
                write!(
                    w,
                    "<div class=\"s{index}\"><strong>{}</strong>{label}</div>",
                    counts[index]
                )?;
            }
            w.write_all(b"</section><footer>Local report &middot; Counts reflect the supplied file only.</footer></body></html>")?;
        }
        _ => {}
    }
    Ok(())
}

// Most report cells are already strings. Borrow them and escape directly into
// the output buffer so large evidence fields don't need intermediate copies.
fn cell(value: &Value) -> Cow<'_, str> {
    match value {
        Value::String(s) => Cow::Borrowed(s),
        Value::Null => Cow::Borrowed(""),
        other => Cow::Owned(text(other)),
    }
}

fn formula_prefix(s: &str) -> bool {
    s.starts_with(['\t', '\n', '\r'])
        || s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
            .starts_with(['=', '+', '-', '@'])
}

pub(crate) fn minimal_csv(s: &str) -> String {
    if s.contains([',', '"', '\r', '\n']) {
        csv(s)
    } else if formula_prefix(s) {
        format!("'{s}")
    } else {
        s.to_owned()
    }
}

struct Csv<'a>(&'a str);

impl fmt::Display for Csv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0;
        let risky = formula_prefix(s);
        f.write_str(if risky { "\"'" } else { "\"" })?;
        for part in s.split_inclusive('"') {
            f.write_str(part)?;
            if part.ends_with('"') {
                f.write_str("\"")?;
            }
        }
        f.write_str("\"")
    }
}

pub(crate) fn csv(s: &str) -> String {
    Csv(s).to_string()
}

struct Html<'a>(&'a str);

impl fmt::Display for Html<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut start = 0;
        for (i, byte) in self.0.bytes().enumerate() {
            let entity = match byte {
                b'&' => "&amp;",
                b'<' => "&lt;",
                b'>' => "&gt;",
                b'"' => "&quot;",
                b'\'' => "&#39;",
                _ => continue,
            };
            f.write_str(&self.0[start..i])?;
            f.write_str(entity)?;
            start = i + 1;
        }
        f.write_str(&self.0[start..])
    }
}

fn html(w: &mut impl Write, row: &Value, level: usize) -> Result<()> {
    let severity = Html(row["severity"].as_str().unwrap_or("Unknown"));
    let id = Html(row["id"].as_str().unwrap_or("Unassigned"));
    let title = Html(row["title"].as_str().unwrap_or("Untitled finding"));
    write!(w,"<article><div class=\"meta\"><b class=\"s{level}\">{severity}</b> {id}</div><h2>{title}</h2>")?;
    for (key, label) in [
        ("timestamp", "Recorded"),
        ("target", "Target"),
        ("endpoint", "Endpoint"),
        ("method", "Method"),
        ("cvss", "CVSS"),
        ("cve", "CVE"),
        ("cwe", "CWE"),
        ("confidence", "Confidence"),
        ("fix_effort", "Fix effort"),
        ("description", "Description"),
        ("impact", "Impact"),
        ("remediation_steps", "Remediation"),
        ("fix_verification", "Verification"),
        ("evidence", "Evidence"),
        ("counterevidence", "Counterevidence"),
        ("confidence_rationale", "Confidence rationale"),
        ("severity_change_conditions", "Severity conditions"),
        ("technical_analysis", "Technical analysis"),
        ("assumptions", "Assumptions"),
        ("dependency_metadata", "Dependency details"),
        ("code_locations", "Code locations"),
        ("update_history", "Revision history"),
        ("poc_description", "Reproduction notes"),
        ("poc_script_code", "Recorded code"),
    ] {
        let value = &row[key];
        if value.is_null() || value.as_array().is_some_and(Vec::is_empty) {
            continue;
        }
        if let Some(items) = value
            .as_array()
            .filter(|items| items.iter().all(Value::is_object))
        {
            write!(w, "<h3>{label}</h3>")?;
            for item in items {
                details(w, item)?;
            }
        } else if value.is_object() {
            write!(w, "<h3>{label}</h3>")?;
            details(w, value)?;
        } else if key == "remediation_steps" && value.is_array() {
            write!(w, "<h3>{label}</h3><ol>")?;
            for step in value.as_array().unwrap() {
                write!(w, "<li>{}</li>", Html(&cell(step)))?;
            }
            w.write_all(b"</ol>")?;
        } else {
            let body = cell(value);
            if body.is_empty() {
                continue;
            }
            let tag = if key == "poc_script_code" { "pre" } else { "p" };
            write!(w, "<h3>{label}</h3><{tag}>{}</{tag}>", Html(&body))?;
        }
    }
    w.write_all(b"</article>")?;
    Ok(())
}

fn details(w: &mut impl Write, item: &Value) -> Result<()> {
    let entries = item.as_object().ok_or("expected a metadata object")?;
    w.write_all(b"<dl>")?;
    for (field, value) in entries {
        if value.is_null() {
            continue;
        }
        let label = field.replace('_', " ");
        let body = cell(value);
        let tag = if matches!(field.as_str(), "snippet" | "fix_before" | "fix_after") {
            "pre"
        } else {
            "span"
        };
        write!(
            w,
            "<dt>{}</dt><dd><{tag}>{}</{tag}></dd>",
            Html(&label),
            Html(&body)
        )?;
    }
    w.write_all(b"</dl>")?;
    Ok(())
}

fn location(item: &Value) -> Option<Value> {
    let path = item["file"].as_str()?.replace('\\', "/");
    if path.split('/').any(|part| matches!(part, "" | "." | "..")) || path.contains(':') {
        return None;
    }
    let mut uri = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            uri.push(b as char);
        } else {
            use std::fmt::Write;
            write!(uri, "%{b:02X}").unwrap();
        }
    }
    let mut physical = json!({"artifactLocation":{"uri":uri}});
    if let Some(start) = item["start_line"].as_u64().filter(|n| *n > 0) {
        physical["region"] = json!({"startLine":start});
        if let Some(end) = item["end_line"].as_u64().filter(|n| *n >= start) {
            physical["region"]["endLine"] = json!(end);
        }
    }
    Some(json!({"physicalLocation":physical}))
}

#[derive(Serialize)]
struct FindingResult<'a> {
    #[serde(rename = "ruleId")]
    rule_id: &'a str,
    level: &'static str,
    message: Message<'a>,
    properties: Properties<'a>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<Value>,
}
#[derive(Serialize)]
struct Message<'a> {
    text: &'a str,
}
#[derive(Serialize)]
struct Properties<'a> {
    strix: Metadata<'a>,
}
#[derive(Serialize)]
struct Metadata<'a> {
    id: &'a Value,
    severity: &'a Value,
    cvss: &'a Value,
}

fn sarif(row: &Value, level: usize) -> FindingResult<'_> {
    let rule = ["cwe", "cve", "id"]
        .iter()
        .find_map(|k| row[*k].as_str().filter(|v| !v.is_empty()))
        .unwrap_or("finding");
    let title = row["title"]
        .as_str()
        .filter(|v| !v.is_empty())
        .unwrap_or("Untitled finding");
    let locations: Vec<_> = row["code_locations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(location)
        .collect();
    FindingResult {
        rule_id: rule,
        level: ["error", "error", "warning", "note"][level],
        message: Message { text: title },
        properties: Properties {
            strix: Metadata {
                id: &row["id"],
                severity: &row["severity"],
                cvss: &row["cvss"],
            },
        },
        locations,
    }
}
