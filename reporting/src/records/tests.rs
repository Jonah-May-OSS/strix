use super::*;
use serde_json::json;

pub(super) struct Fixture(pub(super) PathBuf);
impl Fixture {
    pub(super) fn new() -> Self {
        let mut key = [0; 16];
        getrandom::fill(&mut key).unwrap();
        let dir = std::env::temp_dir().join(format!("run-records-{:x}", u128::from_le_bytes(key)));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn missing_corrupt_and_non_object_records_are_distinct() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("run.json");
    assert_eq!(read(&file)?, "{}");
    for invalid in [
        "{bad",
        "{}[]",
        "not JSON",
        "{\"a\":1,}",
        "{\"a\":\"bad\nstring\"}",
    ] {
        fs::write(&file, invalid)?;
        assert!(read(&file).is_err(), "{invalid:?}");
    }
    fs::write(&file, r#"["array"]"#)?;
    assert_eq!(read(&file)?, "null");
    Ok(())
}

#[test]
fn round_trip_preserves_numeric_text_and_unicode() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("child").join("run.json");
    let name = serde_json::to_string(&file)?;
    let record = r#"{"status":"completed","id":18446744073709551618,"value":1e-09,"rows":[{},[],"雪\\\"\n:,{}"]}"#;
    handle(&format!("write\t{name}\t{record}"))?;
    let actual = fs::read_to_string(&file)?;
    assert!(actual.contains("18446744073709551618"));
    assert!(actual.contains("1e-09"));
    assert!(!actual.ends_with('\n'));
    let roundtrip = handle(&format!("read\t{name}"))?;
    assert_eq!(roundtrip, record);
    assert!(!roundtrip.contains(['\r', '\n']));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&roundtrip)?,
        serde_json::from_str::<serde_json::Value>(record)?
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata()?.permissions().mode() & 0o077, 0);
    }
    Ok(())
}

#[test]
fn formatting_matches_two_space_json_and_keeps_escapes() -> Result<()> {
    let data =
        json!({"first":[],"second":[false, null, 2,{},{"x":"}\\\"[,] : \n\t雪"}],"third":"a\\b"});
    let mut bytes = Vec::new();
    pretty(&data.to_string(), &mut bytes)?;
    assert_eq!(bytes, serde_json::to_vec_pretty(&data)?);
    Ok(())
}

#[test]
fn failed_writes_preserve_the_record_and_remove_staged_files() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("run.json");
    let name = serde_json::to_string(&file)?;
    handle(&format!("write\t{name}\t{{}}"))?;
    for invalid in ["[]", "null", "{", "{\"oops\":NaN}"] {
        assert!(handle(&format!("write\t{name}\t{invalid}")).is_err());
        assert_eq!(fs::read(&file)?, b"{}");
    }
    fs::remove_file(&file)?;
    fs::create_dir(&file)?;
    assert!(replace(&file, "{}").is_err());
    assert!(file.is_dir());
    assert_eq!(fs::read_dir(&root.0)?.count(), 1);
    Ok(())
}

#[test]
fn worker_rejects_unrelated_paths_and_continues_after_errors() -> Result<()> {
    let root = Fixture::new();
    let other = serde_json::to_string(&root.0.join("other.json"))?;
    let record = serde_json::to_string(&root.0.join("run.json"))?;
    let input = format!("read\t\"run.json\"\nwrite\t{other}\t{{}}\nread\t{record}\n");
    let mut out = Vec::new();
    stream(input.as_bytes(), &mut out)?;
    let text = std::str::from_utf8(&out)?;
    let lines: Vec<_> = text.lines().collect();
    assert!(lines[0].starts_with("error\t"));
    assert!(lines[1].starts_with("error\t"));
    assert_eq!(lines[2], "ok\t{}");
    assert!(!root.0.join("other.json").exists());
    Ok(())
}

#[test]
fn csv_row_escapes_formulas_quotes_and_newlines() -> Result<()> {
    let row = json!(["=1+1", "ordinary", "comma,here", "say \"hi\"", "a\r\nb", ""]);
    let encoded = handle(&format!("csv\t{row}"))?;
    let line: String = serde_json::from_str(&encoded)?;
    assert_eq!(
        line,
        "'=1+1,ordinary,\"comma,here\",\"say \"\"hi\"\"\",\"a\r\nb\",\r\n"
    );
    for prefix in ["+", "-", "@", " =", "\u{feff}=", "\t", "\r", "\n"] {
        assert!(export::minimal_csv(prefix)
            .trim_start_matches('"')
            .starts_with('\''));
    }
    Ok(())
}

#[test]
fn large_unicode_record_survives_chunk_boundaries() -> Result<()> {
    let data = json!({"text":"雪\n\\\"   {}[]".repeat(60000),"rows":[true,{}]});
    let root = Fixture::new();
    let file = root.0.join("run.json");
    replace(&file, &data.to_string())?;
    assert_eq!(fs::read(&file)?, serde_json::to_vec_pretty(&data)?);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&read(&file)?)?,
        data
    );
    Ok(())
}

#[test]
fn writer_publishes_multiline_text_and_recovers_from_failed_batch() -> Result<()> {
    let root = Fixture::new();
    let dir = serde_json::to_string(&root.0)?;
    let summary = root.0.join("summary.md");
    let name = serde_json::to_string(&summary)?;
    handle(&format!("executive\t{name}\t\"first\\nsecond\\tline\""))?;
    assert!(fs::read_to_string(summary)?.contains("first\nsecond"));
    let report = json!([{"id":"one","title":"Sample","severity":"high"}]);
    let publish = |saved: &str, rows: &str| handle(&format!("findings\t{dir}\t{saved}\t{rows}"));
    assert_eq!(publish("[]", &report.to_string())?, r#"["one"]"#);
    let index = root.0.join("vulnerabilities.json");
    let original = fs::read(&index)?;
    assert!(publish("[]", r#"[{"id":"../bad"}]"#).is_err());
    assert_eq!(fs::read(index)?, original);
    assert_eq!(publish(r#"["one"]"#, &report.to_string())?, "[]");
    Ok(())
}

#[test]
fn writer_formats_and_publishes_the_same_sarif() -> Result<()> {
    let root = Fixture::new();
    let path = root.0.join("findings.sarif");
    let name = serde_json::to_string(&path)?;
    let input = r#"{"reports":[],"tool_version":"1.0"}"#;
    let formatted = handle(&format!("format-sarif\t{input}"))?;
    handle(&format!("sarif\t{name}\t{input}"))?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&formatted)?,
        serde_json::from_slice::<serde_json::Value>(&fs::read(path)?)?
    );
    Ok(())
}

fn snapshot(
    root: &Fixture,
    reports: &serde_json::Value,
    deleted: bool,
) -> Result<serde_json::Value> {
    let path = json!(root.0.join("run.json"));
    let version = json!("9.9.9");
    let coverage = json!({"entries":[],"agents":[],"skill_gaps":[],"findings":99999});
    let history = if deleted {
        r#","deleted_vulnerability_reports":[{"id":"vuln-0003"}]"#
    } else {
        ""
    };
    let record = format!(
        r#"{{"run_name":"sample","run_id":1,"status":"completed","scan_results":{{"executive_summary":"Scan complete. No critical issues."}},"custom":18446744073709551618{history}}}"#
    );
    let result = handle(&format!(
        "publish-run\t{path}\t{record}\t{version}\t{reports}\t{coverage}"
    ))?;
    Ok(serde_json::from_str(&result)?)
}

#[test]
fn first_empty_save_and_last_withdrawal_have_distinct_index_behavior() -> Result<()> {
    let root = Fixture::new();
    let index = root.0.join("vulnerabilities.json");
    let csv = root.0.join("vulnerabilities.csv");
    snapshot(&root, &json!([]), false)?;
    assert!(!index.exists() && !csv.exists());
    let one = json!([{"id":"vuln-0003","title":"Sample","severity":"medium"}]);
    snapshot(&root, &one, false)?;
    assert!(fs::read_to_string(&csv)?.contains("vuln-0003"));
    snapshot(&root, &json!([]), true)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&fs::read(index)?)?,
        json!([])
    );
    assert_eq!(fs::read_to_string(csv)?.lines().count(), 1);
    Ok(())
}

#[test]
fn run_publication_replaces_indexes_sarif_and_coverage() -> Result<()> {
    let root = Fixture::new();
    let load = |name: &str| -> Result<serde_json::Value> {
        Ok(serde_json::from_slice(&fs::read(root.0.join(name))?)?)
    };
    let one = json!({"id":"vuln-0001","title":"Sample","severity":"medium","timestamp":"2026-07-02 11:00:00 UTC"});
    let two = json!({"id":"vuln-0002","title":"Another","severity":"critical","timestamp":"2026-07-02 09:00:00 UTC"});
    for (reports, count) in [(json!([one]), 1), (json!([one, two]), 1), (json!([]), 0)] {
        let result = snapshot(&root, &reports, true)?;
        assert_eq!(result["warnings"], json!([]));
        assert_eq!(result["published"].as_array().unwrap().len(), count);
        assert_eq!(load("vulnerabilities.json")?, reports);
        let coverage = load("coverage.json")?;
        assert_eq!(coverage["run_name"], "sample");
        assert_eq!(coverage["schema_version"], 1);
        assert_eq!(coverage["entries"], json!([]));
        assert!(root.0.join("penetration_test_report.md").is_file());
        for section in ["summary", "machine_observed"] {
            assert_eq!(
                coverage[section]["findings_filed"],
                reports.as_array().unwrap().len()
            );
        }
        let sarif = load("findings.sarif")?;
        assert_eq!(
            sarif,
            sarif::build(&json!({"reports":reports,"coverage":coverage,"tool_version":"9.9.9"}))?
        );
        let csv = fs::read_to_string(root.0.join("vulnerabilities.csv"))?;
        assert_eq!(csv.lines().count(), 1 + reports.as_array().unwrap().len());
        if reports.as_array().unwrap().len() == 2 {
            assert!(csv
                .lines()
                .nth(1)
                .unwrap()
                .starts_with(r#""vuln-0002","Another","CRITICAL","#));
            assert!(csv
                .lines()
                .nth(2)
                .unwrap()
                .starts_with(r#""vuln-0001","Sample","MEDIUM","#));
            for id in ["vuln-0001", "vuln-0002"] {
                assert!(root.0.join(format!("vulnerabilities/{id}.md")).is_file());
            }
        }
        let summary = fs::read_to_string(root.0.join("penetration_test_report.md"))?;
        assert!(summary.contains("# Security Penetration Test Report"));
        assert!(summary.contains("Scan complete. No critical issues."));
        assert!(read(&root.0.join("run.json"))?.contains("18446744073709551618"));
        assert!(!fs::read_dir(&root.0)?
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".strix-")));
    }
    Ok(())
}

#[test]
fn saved_markdown_is_skipped_and_auxiliary_failures_are_isolated() -> Result<()> {
    let root = Fixture::new();
    fs::create_dir(root.0.join("coverage.json"))?;
    let reports = json!([{"id":"one","title":"Sample","severity":"high"}]);
    let first = snapshot(&root, &reports, false)?;
    assert_eq!(first["published"], json!(["one"]));
    let result = snapshot(&root, &reports, false)?;
    assert_eq!(result["published"], json!([]));
    assert_eq!(result["warnings"], json!(["coverage.json"]));
    assert!(root.0.join("coverage.json").is_dir());
    assert!(root.0.join("vulnerabilities/one.md").is_file());
    assert!(root.0.join("vulnerabilities.csv").is_file());
    let file = root.0.join("findings.sarif");
    assert!(file.is_file());
    fs::remove_file(&file)?;
    fs::create_dir(file)?;
    fs::remove_file(root.0.join("run.json"))?;
    let result = snapshot(&root, &reports, false)?;
    assert_eq!(
        result["warnings"],
        json!(["coverage.json", "findings.sarif"])
    );
    assert!(root.0.join("run.json").is_file());
    assert!(root.0.join("vulnerabilities/one.md").is_file());
    Ok(())
}

#[test]
fn failure_to_commit_run_record_fails_publication() -> Result<()> {
    let root = Fixture::new();
    fs::create_dir(root.0.join("run.json"))?;
    assert!(snapshot(&root, &json!([]), true).is_err());
    assert!(root.0.join("vulnerabilities.json").is_file());
    assert!(root.0.join("run.json").is_dir());
    Ok(())
}

#[test]
fn report_snapshot_restores_both_files_and_keeps_numeric_lexemes() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("run.json");
    let missing: serde_json::Value = serde_json::from_str(&super::snapshot(&file)?)?;
    assert_eq!(missing, json!({"record":{}}));
    fs::write(
        &file,
        r#"{"large":123456789012345678901234567890123,"scan_results":{"executive_summary":"Summary containing \"quotes\""}} "#,
    )?;
    fs::write(
        root.0.join("vulnerabilities.json"),
        r#"[{"id":"vuln-0001","title":"Old\n name"},{"id":"vuln-0002","title":"Stable"}]"#,
    )?;
    let output = super::snapshot(&file)?;
    assert!(output.contains("123456789012345678901234567890123"));
    let snapshot: serde_json::Value = serde_json::from_str(&output)?;
    assert!(snapshot["markdown"]
        .as_str()
        .unwrap()
        .contains("Summary containing \"quotes\""));
    assert_eq!(snapshot["findings"][0]["title"], "Old name");
    Ok(())
}

#[test]
fn findings_only_restore_repairs_legacy_headings_on_publication() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("run.json");
    let index = root.0.join("vulnerabilities.json");
    let md = root.0.join("vulnerabilities/vuln-0001.md");
    fs::create_dir(md.parent().unwrap())?;
    let rows = json!([{"id":"vuln-0001","title":"XSS in\r\n search\tform",
        "severity":"medium","timestamp":"2026-01-01 00:00:00 UTC"}]);
    fs::write(&index, rows.to_string())?;
    fs::write(&md, "# XSS in\r\n search\tform\n")?;
    let saved: serde_json::Value = serde_json::from_str(&super::snapshot(&file)?)?;
    assert_eq!(saved["record"], json!({}));
    assert_eq!(saved["findings"][0]["title"], "XSS in search form");
    assert!(!file.exists());
    snapshot(&root, &saved["findings"], false)?;
    assert!(fs::read_to_string(&md)?.starts_with("# XSS in search form\n"));
    fs::write(index, "[]")?;
    let empty: serde_json::Value = serde_json::from_str(&super::snapshot(&file)?)?;
    assert_eq!(empty["findings"], json!([]));
    Ok(())
}

#[test]
fn report_snapshot_fails_closed_on_either_corrupt_file() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("run.json");
    let rows = root.0.join("vulnerabilities.json");
    fs::write(&file, "{")?;
    assert!(super::snapshot(&file)
        .unwrap_err()
        .to_string()
        .contains("run.json"));
    fs::write(&file, "[]")?;
    assert_eq!(super::snapshot(&file)?, "null");
    fs::write(&file, r#"{"status":"completed"}"#)?;
    fs::write(&rows, "[")?;
    assert!(super::snapshot(&file)
        .unwrap_err()
        .to_string()
        .contains("vulnerabilities.json"));
    assert_eq!(fs::read_to_string(&rows)?, "[");
    Ok(())
}

#[test]
fn restore_separates_usage_without_reencoding_or_confusing_nested_fields() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("run.json");
    let usage = r#"{"cost":1.2300e-1,"label":"\t\n","large":123456789012345678901234}"#;
    let source = format!("{{\n\t\"nested\":{{\"llm_usage\":{usage}}},\"llm_\\u0075sage\":\t{usage},\"start_time\":\"then\",\"end_time\":false,\"scan_results\":[]}}");
    fs::write(&file, &source)?;
    let reply = super::snapshot(&file)?;
    let view: serde_json::Value = serde_json::from_str(&reply)?;
    assert_eq!(view["start_time"], "then");
    assert!(view.get("end_time").is_none());
    assert!(view.get("markdown").is_none());
    assert_eq!(view["record"]["llm_usage"]["cost"], 0.123);
    assert!(view["record"]["llm_usage"].get("large").is_none());
    assert!(reply.contains(usage));
    assert_eq!(fs::read_to_string(file)?, source);
    Ok(())
}

#[test]
fn restore_accepts_only_usage_objects_and_rejects_ambiguous_bills() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("run.json");
    for raw in ["null", "17", "[]", r#""invalid""#] {
        fs::write(&file, format!(r#"{{"llm_usage":{raw},"end_time":"now"}}"#))?;
        let output = super::snapshot(&file)?;
        let view: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(view["end_time"], "now");
        assert!(view.get("start_time").is_none());
        assert_eq!(view["record"]["llm_usage"]["cost"], 0.0);
    }
    fs::write(&file, r#"{"llm_usage":{},"llm_usage":{"cost":5}}"#)?;
    assert!(super::snapshot(&file).is_err());
    Ok(())
}

#[test]
fn saved_ledger_matches_compact_input_after_pretty_printing() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("run.json");
    let usage = r#"{"label":" a  b \" \\ \t ","provider":"x y","cost":2.25}"#;
    replace(&file, &format!(r#"{{"llm_usage":{usage}}}"#))?;
    assert_eq!(read(&file)?, format!(r#"{{"llm_usage":{usage}}}"#));
    Ok(())
}

#[test]
fn markdown_sync_repairs_missing_and_stale_files_without_a_host_cache() -> Result<()> {
    let root = Fixture::new();
    let mut reports = json!([{"id":"one","title":"First"},{"id":"two","title":"Other"}]);
    reports[0]["description"] = json!("data ".repeat(4000));
    snapshot(&root, &reports, false)?;
    let md = root.0.join("vulnerabilities/one.md");
    let original = fs::read(&md)?;
    assert!(original.len() > 16384);
    let mut altered = original.clone();
    altered[16384] ^= 1;
    for incorrect in [
        altered,
        original[..8192].to_vec(),
        [original.as_slice(), b"extra"].concat(),
    ] {
        fs::write(&md, incorrect)?;
        assert_eq!(
            snapshot(&root, &reports, false)?["published"],
            json!(["one"])
        );
        assert_eq!(fs::read(&md)?, original);
    }
    fs::remove_file(&md)?;
    assert_eq!(
        snapshot(&root, &reports, false)?["published"],
        json!(["one"])
    );
    reports[0]["title"] = json!("Later");
    assert_eq!(
        snapshot(&root, &reports, false)?["published"],
        json!(["one"])
    );
    assert!(fs::read_to_string(&md)?.starts_with("# Later"));
    assert_eq!(snapshot(&root, &reports, false)?["published"], json!([]));
    Ok(())
}

#[cfg(unix)]
#[test]
fn markdown_sync_never_reads_through_a_link() -> Result<()> {
    let root = Fixture::new();
    let reports = json!([{"id":"one","title":"First"}]);
    snapshot(&root, &reports, false)?;
    let md = root.0.join("vulnerabilities/one.md");
    let other = root.0.join("other");
    fs::rename(&md, &other)?;
    std::os::unix::fs::symlink(&other, &md)?;
    assert!(snapshot(&root, &reports, false).is_err());
    assert!(md.is_symlink());
    assert!(fs::read_to_string(other)?.starts_with("# First"));
    Ok(())
}

#[test]
fn publishing_uses_only_the_current_records_sections_and_provenance() -> Result<()> {
    let root = Fixture::new();
    let path = json!(root.0.join("run.json"));
    let mut cache = provenance::Cache::default();
    for name in ["first", "other"] {
        let record = json!({"run_id":"same","scan_results":{"executive_summary":name},
            "targets_info":[{"type":"repository","details":{"target_repo":format!("https://example.org/team/{name}.git")}}]});
        let request = format!("publish-run\t{path}\t{record}\tnull\t[]\tnull");
        dispatch(&request, &mut cache)?;
        let sarif: serde_json::Value =
            serde_json::from_slice(&fs::read(root.0.join("findings.sarif"))?)?;
        assert_eq!(
            sarif["runs"][0]["properties"]["repository"],
            format!("team/{name}")
        );
        let report = fs::read_to_string(root.0.join("penetration_test_report.md"))?;
        assert!(report.ends_with(&format!(
            "{}\n",
            crate::render::sections(&record["scan_results"])
        )));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&read(&root.0.join("run.json"))?)?,
            record
        );
    }
    Ok(())
}

#[test]
fn invalid_late_finding_leaves_the_published_batch_untouched() -> Result<()> {
    let root = Fixture::new();
    snapshot(&root, &json!([{"id":"original","title":"Saved"}]), false)?;
    let file = root.0.join("vulnerabilities.json");
    let before = fs::read(&file)?;
    let bad = json!([{"id":"new","title":"Valid"},{"id":"../bad","title":"Invalid"}]);
    assert!(snapshot(&root, &bad, false).is_err());
    assert_eq!(fs::read(file)?, before);
    assert!(!root.0.join("vulnerabilities/new.md").exists());
    Ok(())
}

#[test]
fn publication_and_restore_redact_the_roster_without_rounding_other_fields() -> Result<()> {
    let root = Fixture::new();
    let file = root.0.join("run.json");
    let path = json!(file);
    let record = r#"{"mcp_connections":["example",{"key":"private"}],"mcp_connection_status":[{"name":"example","tool_count":2,"dead":false,"config":"private"}],"large":100000000000000000000000000000000000019}"#;
    fs::write(&file, record)?;
    assert!(!super::snapshot(&file)?.contains("private"));
    assert_eq!(fs::read_to_string(&file)?, record);
    let reply = handle(&format!("publish-run\t{path}\t{record}\tnull\t[]\tnull"))?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply)?["warnings"],
        json!([])
    );
    let saved = read(&file)?;
    assert!(!saved.contains("private"));
    assert!(saved.contains("100000000000000000000000000000000000019"));
    let value: serde_json::Value = serde_json::from_str(&saved)?;
    assert_eq!(value["mcp_connections"], json!(["example"]));
    assert_eq!(
        value["mcp_connection_status"],
        json!([{"name":"example","tool_count":2,"dead":false}])
    );
    Ok(())
}

#[test]
fn publication_reads_the_roster_locally_and_rechecks_each_save() -> Result<()> {
    let root = Fixture::new();
    let state = root.0.join(".state");
    fs::create_dir(&state)?;
    let graph = state.join("agents.json");
    let path = json!(root.0.join("run.json"));
    let payload = json!({"entries":[{"agent_id":"child","risk_area":"Review","surface":"Sample","outcome":"no_issue_found"}],
        "risk_phrasings":{"sample_class":["sample class"]}});
    let save = || -> Result<(serde_json::Value, serde_json::Value)> {
        let result = handle(&format!("publish-run\t{path}\t{{}}\tnull\t[]\t{payload}"))?;
        let receipt: serde_json::Value = serde_json::from_str(&result)?;
        let body = fs::read_to_string(root.0.join("coverage.json"))?;
        assert!(!body.contains("private") && !body.contains("risk_phrasings"));
        Ok((receipt["warnings"].clone(), serde_json::from_str(&body)?))
    };
    let mut roster = json!({"statuses":{"root":"completed","child":"completed"},
        "parent_of":{"child":"root"},"names":{"root":"Zed","child":"Anne"},
        "metadata":{"root":{"skills":["sample_class"]},"child":{"task":"Review","notes":"private",
        "skills":["sample_class","sample_class",{"name":"private"}]}},"messages":["private"]});
    fs::write(&graph, roster.to_string())?;
    let (warnings, doc) = save()?;
    assert_eq!(warnings, json!([]));
    let agents = &doc["machine_observed"]["agents"];
    assert_eq!(agents[0]["agent_name"], "Anne");
    assert_eq!(agents[0]["task"], "Review");
    assert_eq!(agents[1]["is_root"], true);
    assert_eq!(doc["summary"]["gaps"], 1);
    assert_eq!(doc["summary"]["surfaces_reviewed"], 1);
    let sarif: serde_json::Value =
        serde_json::from_slice(&fs::read(root.0.join("findings.sarif"))?)?;
    assert_eq!(sarif["runs"][0]["results"][0]["kind"], "pass");
    assert!(doc["gaps"][0]["detail"]
        .as_str()
        .unwrap()
        .starts_with("Agent(s) Anne, Zed were assigned"));
    roster["parent_of"] = json!({});
    fs::write(&graph, roster.to_string())?;
    let (_, doc) = save()?;
    assert_eq!(doc["gaps"][1]["agent_name"], "Zed");
    fs::write(&graph, "{")?;
    let (warnings, doc) = save()?;
    assert_eq!(warnings, json!(["coverage roster"]));
    assert_eq!(doc["machine_observed"]["agents"], json!([]));
    assert_eq!(doc["entries"][0]["outcome"], "no_issue_found");
    assert!(root.0.join("findings.sarif").is_file());
    assert!(root.0.join("run.json").is_file());
    fs::remove_file(graph)?;
    assert_eq!(save()?.0, json!([]));
    Ok(())
}
