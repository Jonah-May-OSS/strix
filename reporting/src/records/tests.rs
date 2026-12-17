use super::*;
use serde_json::json;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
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
