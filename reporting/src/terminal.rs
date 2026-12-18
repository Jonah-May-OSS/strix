//! Terminal presentation for supplied records. Styles are constants, never data.
use crate::{render::text, Result};
use serde_json::Value;
use std::fmt::Write;

const LEVELS: [(&str, &str); 5] = [
    ("critical", "#dc2626"),
    ("high", "#ea580c"),
    ("medium", "#d97706"),
    ("low", "#65a30d"),
    ("info", "#0284c7"),
];
/// Match the CLI's ordered severity scale. Unknown labels must never pass CI.
pub(crate) fn fails_build(threshold: Option<&str>, severities: &[Value]) -> std::io::Result<bool> {
    let rank = |label: &str| {
        LEVELS
            .iter()
            .position(|(level, _)| label.eq_ignore_ascii_case(level))
    };
    let Some(threshold) = threshold else {
        return Ok(!severities.is_empty());
    };
    let limit = rank(threshold).ok_or(std::io::ErrorKind::InvalidInput)?;
    Ok(severities.iter().any(|value| {
        let label = value.as_str().unwrap_or_default().trim();
        !label.eq_ignore_ascii_case("none") && rank(label).is_none_or(|n| n <= limit)
    }))
}

const UNKNOWN: &str = "#6b7280";
const FIELD: &str = "bold #4ade80";
const SEPARATOR: &str = "  ·  ";

#[derive(Default, serde::Serialize)]
pub struct Spans(Vec<(String, String)>);

pub(super) fn safe(raw: &str, multiline: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_control() && !(multiline && matches!(c, '\n' | '\t')) {
            write!(out, "\\x{:02x}", c as u32).unwrap();
        } else {
            out.push(c);
        }
    }
    out
}

fn number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.trim().parse().ok())
        .filter(|v| v.is_finite())
}
fn count(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| value.as_str()?.trim().parse().ok())
        .unwrap_or_else(|| value.as_f64().unwrap_or_default() as u64)
}
fn tokens(value: &Value) -> String {
    let n = count(value);
    match n {
        1_000_000.. => format!("{:.1}M", n as f64 / 1_000_000.),
        1000.. => format!("{:.1}K", n as f64 / 1000.),
        _ => n.to_string(),
    }
}
impl Spans {
    fn push(&mut self, value: impl Into<String>, style: &str) {
        let s = value.into();
        if !s.is_empty() {
            self.0.push((s, style.into()));
        }
    }
    fn plain(&mut self, s: &str) {
        self.push(s, "");
    }
    fn label(&mut self, label: &str, value: &str, style: &str) {
        if !value.is_empty() {
            self.plain("\n\n");
            self.push(format!("{label}: "), FIELD);
            self.push(safe(value, false), style);
        }
    }
    fn section(&mut self, label: &str, value: &Value, style: &str) {
        let body = text(value);
        if !body.is_empty() {
            self.plain("\n\n");
            self.push(label, FIELD);
            self.plain("\n");
            self.push(safe(&body, true), style);
        }
    }
    fn finding(&mut self, row: &Value) {
        if let Some(title) = row["title"].as_str().filter(|s| !s.is_empty()) {
            self.push("Vulnerability Report", "bold #ea580c");
            self.label("Title", title, "");
        }
        if let Some(level) = row["severity"].as_str() {
            let color = LEVELS
                .iter()
                .find(|(name, _)| level.eq_ignore_ascii_case(name))
                .map_or(UNKNOWN, |(_, c)| c);
            self.label("Severity", &level.to_uppercase(), &format!("bold {color}"));
        }
        let score = number(&row["cvss"]);
        if let Some(n) = score {
            let color = [9., 7., 4., 0.1]
                .iter()
                .position(|min| n >= *min)
                .map_or(UNKNOWN, |idx| LEVELS[idx].1);
            self.label("CVSS Score", &format!("{n:.1}"), &format!("bold {color}"));
        }
        for (key, label) in [
            ("target", "Target"),
            ("endpoint", "Endpoint"),
            ("method", "Method"),
            ("cve", "CVE"),
        ] {
            self.label(label, &text(&row[key]), "");
        }
        let vector = &row["cvss_breakdown"];
        let parts: Vec<_> = [
            ("attack_vector", "AV"),
            ("attack_complexity", "AC"),
            ("privileges_required", "PR"),
            ("user_interaction", "UI"),
            ("scope", "S"),
            ("confidentiality", "C"),
            ("integrity", "I"),
            ("availability", "A"),
        ]
        .iter()
        .filter_map(|(key, short)| {
            vector[key]
                .as_str()
                .filter(|v| !v.is_empty())
                .map(|v| format!("{short}:{v}"))
        })
        .collect();
        self.label("CVSS Vector", &parts.join("/"), "dim");
        let dep = &row["dependency_metadata"];
        self.label(
            "Contextual CVSS Vector",
            &text(&dep["contextual_cvss_vector"]),
            "dim",
        );
        if let Some(n) = number(&dep["advisory_cvss"]).filter(|v| Some(*v) != score) {
            self.label("Advisory CVSS", &format!("{n:.1}"), "dim");
        }
        self.section(
            "Contextual CVSS Reasoning",
            &dep["contextual_cvss_reasoning"],
            "",
        );
        for (key, label) in [
            ("description", "Description"),
            ("impact", "Impact"),
            ("technical_analysis", "Technical Analysis"),
            ("poc_description", "PoC Description"),
        ] {
            self.section(label, &row[key], "");
        }
        self.section("PoC Code", &row["poc_script_code"], "dim");
        if let Some(items) = row["code_locations"].as_array().filter(|a| !a.is_empty()) {
            self.plain("\n\n");
            self.push("Code Locations", FIELD);
            for (i, loc) in items.iter().enumerate() {
                self.plain("\n\n");
                self.push(format!("  Location {}: ", i + 1), "dim");
                self.push(
                    safe(loc["file"].as_str().unwrap_or("unknown"), false),
                    "bold",
                );
                if let Some(start) = loc["start_line"].as_u64() {
                    self.plain(&format!(":{start}"));
                    if let Some(end) = loc["end_line"].as_u64().filter(|n| *n > 0 && *n != start) {
                        self.plain(&format!("-{end}"));
                    }
                }
                if let Some(label) = loc["label"].as_str().filter(|s| !s.is_empty()) {
                    self.push(format!("\n  {}", safe(label, false)), "italic dim");
                }
                if let Some(snippet) = loc["snippet"].as_str().filter(|s| !s.is_empty()) {
                    self.plain("\n  ");
                    self.push(safe(snippet, true), "dim");
                }
                let mut first = true;
                for (key, prefix) in [("fix_before", "\n  - "), ("fix_after", "\n  + ")] {
                    if let Some(body) = loc[key].as_str().filter(|s| !s.is_empty()) {
                        if first {
                            self.plain("\n  Fix:");
                            first = false;
                        }
                        self.push(prefix, "dim");
                        self.push(safe(body, true), "dim");
                    }
                }
            }
        }
        self.section("Remediation", &row["remediation_steps"], "");
    }

    fn stats(&mut self, input: &Value, live: bool) -> Result<()> {
        let sub = input["subscription"].as_bool().unwrap_or(false);
        let levels = input["severities"]
            .as_array()
            .ok_or("expected severities")?;
        let total = levels.len();
        if live {
            if count(&input["usage"]["requests"]) == 0 {
                if let Some(phase) = input["startup_phase"].as_str() {
                    self.push(format!("{}...", safe(phase, false)), "dim");
                    self.plain("\n\n");
                }
            }
            self.push("Model ", "dim");
            self.push(
                safe(input["model"].as_str().unwrap_or("unknown"), false),
                "white",
            );
            if sub {
                self.push(SEPARATOR, "dim white");
                self.push("ChatGPT subscription", "#22c55e");
            }
            self.plain("\n");
            if let Some(models) = input["effort_models"].as_array().filter(|a| !a.is_empty()) {
                self.push("Sub-agent models ", "dim");
                self.push(
                    models
                        .iter()
                        .map(|v| safe(&text(v), false))
                        .collect::<Vec<_>>()
                        .join(", "),
                    "white",
                );
                self.plain("\n");
            }
            self.push("Vulnerabilities ", "dim");
            self.push(total.to_string(), "white");
            self.plain("\n");
        } else if total == 0 {
            self.push("Vulnerabilities  ", "bold #22c55e");
            self.push("0", "bold white");
            self.push(" (No exploitable vulnerabilities detected)", "dim green");
            self.plain("\n");
        } else {
            self.push("Vulnerabilities  ", "bold red");
        }
        if total > 0 {
            let mut first = true;
            for (level, color) in LEVELS {
                let n = levels
                    .iter()
                    .filter(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(level)))
                    .count();
                if n > 0 {
                    if !first {
                        self.push(" | ", "dim white");
                    }
                    first = false;
                    self.push(format!("{}: ", level.to_uppercase()), color);
                    self.push(n.to_string(), &format!("bold {color}"));
                }
            }
            if !live {
                self.push(" (Total: ", "dim white");
                self.push(total.to_string(), "bold yellow");
                self.push(")", "dim white");
            }
            self.plain("\n");
        }
        let usage = &input["usage"];
        self.plain("\n");
        if count(&usage["requests"]) == 0 {
            self.push("Cost ", "dim");
            if sub {
                self.push("$0.00 ", "#22c55e");
                self.push("(subscription) ", "dim");
            } else {
                self.push("$0.0000 ", "#fbbf24");
            }
            self.push("· ", "dim white");
            self.push("Tokens ", "dim");
            self.push("0", "white");
            return Ok(());
        }
        self.push("Input Tokens ", "dim");
        self.push(tokens(&usage["input_tokens"]), "white");
        let details = &usage["input_tokens_details"];
        let cached = &details.get(0).unwrap_or(details)["cached_tokens"];
        if live || count(cached) > 0 {
            self.push(SEPARATOR, "dim white");
            self.push("Cached Tokens ", "dim");
            self.push(tokens(cached), "white");
        }
        self.push(if live { "\n" } else { SEPARATOR }, "dim white");
        self.push("Output Tokens ", "dim");
        self.push(tokens(&usage["output_tokens"]), "white");
        let cost = number(&usage["cost"]).unwrap_or_default().max(0.);
        if sub || live || cost > 0. {
            self.push(SEPARATOR, "dim white");
            self.push("Cost ", "dim");
            if sub {
                self.push("$0.00", "#22c55e");
                self.push(" (subscription)", "dim");
            } else {
                self.push(format!("${cost:.4}"), "#fbbf24");
            }
        }
        Ok(())
    }
}

pub fn render(input: &Value) -> Result<Spans> {
    let mut output = Spans::default();
    match input["kind"].as_str() {
        Some("finding") if input["report"].is_object() => output.finding(&input["report"]),
        Some("live") => output.stats(input, true)?,
        Some("final") => output.stats(input, false)?,
        _ => return Err("invalid terminal report".into()),
    }
    Ok(output)
}

/// Dispatch statistics and SDK pricing requests. Flush before waiting for the next.
pub fn stats_stream(reader: impl std::io::BufRead, mut writer: impl std::io::Write) -> Result<()> {
    let mut pricing = crate::pricing::Resolver::default();
    for line in reader.lines() {
        let line = line?;
        if let Some(input) = line.strip_prefix("prepare-usage\t") {
            crate::usage::estimate::write_plan(input, &mut writer)?;
        } else if let Some(input) = line.strip_prefix("callback\t") {
            crate::usage::receipt::transition(input, &mut writer)?;
        } else if let Some(input) = line.strip_prefix("pricing\t") {
            serde_json::to_writer(&mut writer, &pricing.lookup(input)?)?;
        } else {
            let snapshot: Value = serde_json::from_str(&line)?;
            if !matches!(snapshot["kind"].as_str(), Some("live" | "final")) {
                return Err("expected terminal statistics".into());
            }
            serde_json::to_writer(&mut writer, &render(&snapshot)?)?;
        }
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_label_is_only_shown_before_the_first_response() -> Result<()> {
        for (requests, show) in [
            (Value::Null, true),
            (0.into(), true),
            ((-1).into(), true),
            ("invalid".into(), true),
            (" 1 ".into(), false),
            (1.into(), false),
        ] {
            let mut snapshot = serde_json::json!({"kind":"live","severities":[],
                "startup_phase":"Starting\nup","usage":{"requests":requests}});
            let label = r"Starting\x0aup...";
            assert_eq!(render(&snapshot)?.0[0].0 == label, show);
            snapshot["kind"] = "final".into();
            assert!(!render(&snapshot)?.0.iter().any(|(s, _)| s == label));
        }
        Ok(())
    }

    #[test]
    fn headless_thresholds_cover_the_entire_scale() {
        let levels = ["critical", "high", "medium", "low", "info", "none"];
        assert!(!fails_build(None, &[]).unwrap());
        for (n, severity) in levels.iter().enumerate() {
            let rows = [Value::from(format!(" {} ", severity.to_uppercase()))];
            assert!(fails_build(None, &rows).unwrap());
            for (limit, threshold) in levels[..5].iter().enumerate() {
                assert!(!fails_build(Some(threshold), &[]).unwrap());
                assert_eq!(fails_build(Some(threshold), &rows).unwrap(), n <= limit);
            }
        }
        assert!(fails_build(Some("high"), &["info".into(), "low".into(), "high".into()]).unwrap());
    }

    #[test]
    fn unranked_severities_fail_closed() {
        for severity in [Value::Null, "severe".into(), "".into(), 1.into()] {
            assert!(fails_build(Some("critical"), &["none".into(), severity]).unwrap());
        }
        assert!(fails_build(Some("unknown"), &["low".into()]).is_err());
    }

    use serde_json::json;
    #[test]
    fn stream_is_framed_and_rejects_findings() -> Result<()> {
        let mut output = Vec::new();
        let mut requests = String::new();
        let mut expected = Vec::new();
        for kind in ["live", "final"] {
            let input = json!({"kind":kind, "model":"sample\nmodel", "severities":["low"]});
            writeln!(requests, "{input}")?;
            expected.push(serde_json::to_string(&render(&input)?)?);
        }
        requests.push_str(r#"{"kind":"finding","report":{}}"#);
        assert!(stats_stream(requests.as_bytes(), &mut output).is_err());
        assert_eq!(String::from_utf8(output)?, expected.join("\n") + "\n");
        Ok(())
    }

    #[test]
    fn matches_python_text_and_style_ranges() -> Result<()> {
        let cases: Vec<Value> = serde_json::from_str(include_str!("terminal_cases.json"))?;
        for case in cases {
            let mut plain = String::new();
            let mut ranges = vec![];
            for (body, style) in render(&case["input"])?.0 {
                let start = plain.chars().count();
                plain.push_str(&body);
                if !style.is_empty() {
                    ranges.push(json!([start, plain.chars().count(), style]));
                }
            }
            assert_eq!(case["text"], plain);
            assert_eq!(case["spans"], Value::Array(ranges));
        }
        Ok(())
    }
    #[test]
    fn finding_markup_is_literal_and_remediation_is_multiline() -> Result<()> {
        let spans = render(
            &json!({"kind":"finding","report":{"title":"[bold]demo[/]\u{1b}[2J",
            "severity":"high","remediation_steps":["A","B"]}}),
        )?;
        assert!(spans.0.iter().any(|(_, style)| !style.is_empty()));
        let plain: String = spans.0.into_iter().map(|(s, _)| s).collect();
        assert!(plain.contains(r"[bold]demo[/]\x1b[2J"));
        assert!(plain.contains("Remediation\nA\nB"));
        Ok(())
    }

    #[test]
    fn control_bytes_are_displayed_literally() -> Result<()> {
        let spans = render(
            &json!({"kind":"finding","report":{"title":"a\u{1b}[2J\nb","description":"a\nb\u{9b}"}}),
        )?;
        let plain: String = spans.0.into_iter().map(|p| p.0).collect();
        assert!(plain.contains("a\\x1b[2J\\x0ab"));
        assert!(plain.contains("a\nb\\x9b"));
        assert_eq!(tokens(&json!("1234")), "1.2K");
        assert_eq!(tokens(&json!(-5)), "0");
        Ok(())
    }
}
