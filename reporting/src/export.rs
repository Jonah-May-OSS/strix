use crate::{
    render::{markdown, text},
    Result,
};
use serde_json::{json, Value};
use std::io::Write;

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
            let cells = [
                "id",
                "title",
                "severity",
                "timestamp",
                "cvss",
                "target",
                "remediation_steps",
            ]
            .map(|key| csv(&text(&row[key])));
            write!(w, "{}\r\n", cells.join(","))?;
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

pub(crate) fn csv(s: &str) -> String {
    let risky = s.starts_with(['\t', '\n', '\r'])
        || s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
            .starts_with(['=', '+', '-', '@']);
    let prefix = if risky { "'" } else { "" };
    format!("\"{prefix}{}\"", s.replace('"', "\"\""))
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn html(w: &mut impl Write, row: &Value, level: usize) -> Result<()> {
    let severity = escape(row["severity"].as_str().unwrap_or("Unknown"));
    let id = escape(row["id"].as_str().unwrap_or("Unassigned"));
    let title = escape(row["title"].as_str().unwrap_or("Untitled finding"));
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
                write!(w, "<li>{}</li>", escape(&text(step)))?;
            }
            w.write_all(b"</ol>")?;
        } else {
            let body = text(value);
            if body.is_empty() {
                continue;
            }
            let tag = if key == "poc_script_code" { "pre" } else { "p" };
            write!(w, "<h3>{label}</h3><{tag}>{}</{tag}>", escape(&body))?;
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
        let label = escape(&field.replace('_', " "));
        let body = escape(&text(value));
        let tag = if matches!(field.as_str(), "snippet" | "fix_before" | "fix_after") {
            "pre"
        } else {
            "span"
        };
        write!(w, "<dt>{label}</dt><dd><{tag}>{body}</{tag}></dd>")?;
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

fn sarif(row: &Value, level: usize) -> Value {
    let rule = ["cwe", "cve", "id"]
        .iter()
        .find_map(|k| row[*k].as_str().filter(|v| !v.is_empty()))
        .unwrap_or("finding");
    let title = row["title"]
        .as_str()
        .filter(|v| !v.is_empty())
        .unwrap_or("Untitled finding");
    let mut result = json!({"ruleId":rule,"level":(["error","error","warning","note"][level]),
        "message":{"text":title},"properties":{"strix":{"id":row["id"],"severity":row["severity"],"cvss":row["cvss"]}}});
    let locations: Vec<_> = row["code_locations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(location)
        .collect();
    if !locations.is_empty() {
        result["locations"] = Value::Array(locations);
    }
    result
}
