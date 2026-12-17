use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Output, Stdio};

const RICH: &str = r#"[{"id":"case-1","title":"Résumé & <script>demo()</script>","severity":"high","cvss":7.5,"timestamp":"2026-12-16","description":"A local example.","target":"example.invalid","impact":"Example impact.","remediation_steps":["Review","Verify"],"poc_description":"Recorded text","poc_script_code":"line\n```\nline","code_locations":[{"file":"src/a b.rs","start_line":2,"end_line":4,"label":"Example","snippet":"sample","fix_before":"old","fix_after":"new"}],"update_history":[{"timestamp":"Today","agent_name":"Reviewer","previous_severity":"medium","fields":["severity"],"reason":"Confirmed"}]}]"#;

fn invoke(args: &[&str], input: &str) -> Output {
    let mut p = Command::new(env!("CARGO_BIN_EXE_strix-report"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        p.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    }
    p.wait_with_output().unwrap()
}
fn ok(args: &[&str], input: &str) -> String {
    let o = invoke(args, input);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}
fn parsed(args: &[&str], input: &str) -> Value {
    serde_json::from_str(&ok(args, input)).unwrap()
}

#[test]
fn bom_and_severity() {
    assert_eq!(
        parsed(
            &["summary", "-"],
            "\u{feff}[{\"severity\":\" HIGH \"},{},{\"severity\":\"Info\"}]"
        ),
        json!({"critical":0,"medium":0,"low":2,"high":1})
    );
}

#[test]
fn json_round_trip() {
    assert_eq!(
        parsed(&["json", "-"], RICH),
        serde_json::from_str::<Value>(RICH).unwrap()
    );
}

#[test]
fn markdown_rich_sections() {
    let md = ok(&["markdown", "-"], RICH);
    for expected in [
        "````text\nline\n```\nline\n````",
        "lines 2-4",
        "- old\n+ new",
        "Review\nVerify",
        "Previous severity: medium",
        "Reason: Confirmed",
    ] {
        assert!(md.contains(expected), "{md}");
    }
}

#[test]
fn html_is_inert() {
    let body = ok(&["html", "-"], RICH);
    assert!(!body.contains("<script>"));
    assert!(body.contains("&lt;script&gt;"));
    assert!(body.contains("default-src 'none'"));
    assert!(body.contains("<strong>1</strong>High"));
    assert!(body.contains("<ol><li>Review</li><li>Verify</li></ol>"));
    assert!(body.contains("<dt>reason</dt><dd><span>Confirmed</span>"));
    assert!(body.ends_with("</html>"));
}

#[test]
fn csv_quotes_and_formulas() {
    let csv = ok(
        &["csv", "-"],
        r#"[{"id":"=1","title":"  +2,\"x\"\ny","target":"@host"}]"#,
    );
    assert!(csv.contains("\"'=1\",\"'  +2,\"\"x\"\"\ny\""));
    assert!(csv.contains("\"'@host\""));
    assert!(csv.ends_with("\r\n"));
}

#[test]
fn sarif_locations() {
    let doc = parsed(&["sarif", "-"], RICH);
    assert_eq!(doc["version"], "2.1.0");
    let result = &doc["runs"][0]["results"][0];
    assert_eq!(result["level"], "error");
    let loc = &result["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], "src/a%20b.rs");
    assert_eq!(loc["region"]["endLine"], 4);
    let unsafe_paths = r#"[{"code_locations":[{"file":"../x"},{"file":"/x"},{"file":"C:\\x"}]}]"#;
    assert!(!ok(&["sarif", "-"], unsafe_paths).contains("physicalLocation"));
}

#[test]
fn ticket_bodies_are_scoped() {
    let gh = parsed(&["github", "-", "case-1"], RICH);
    assert!(gh["body"].as_str().unwrap().contains("Review\n    Verify"));
    let jira = parsed(
        &[
            "jira",
            "-",
            "case-1",
            "--project",
            "OPS",
            "--issue-type",
            "Bug",
        ],
        RICH,
    );
    assert_eq!(jira["fields"]["project"]["key"], "OPS");
    assert_eq!(jira["fields"]["issuetype"]["name"], "Bug");
    assert_eq!(jira["fields"]["description"]["type"], "doc");
    for payload in [gh, jira] {
        assert!(!payload.to_string().contains("Recorded text"));
    }
}

#[test]
fn bad_inputs_and_ambiguous_tickets() {
    for invalid in ["{}", "[null]", "[1]", "[] trailing", "["] {
        assert!(!invoke(&["json", "-"], invalid).status.success());
    }
    for args in [
        &["github", "-", "x"][..],
        &["jira", "-", "x", "--project", "DEMO"],
    ] {
        for input in [
            "[]",
            r#"[{"id":"x","title":"one"},{"id":"x","title":"two"}]"#,
        ] {
            let result = invoke(args, input);
            assert!(!result.status.success());
            assert!(result.stdout.is_empty());
        }
    }
    assert!(!invoke(&["jira", "-", "x"], "").status.success());
}

#[test]
fn empty_files_and_empty_lists_differ() {
    assert!(!invoke(&["summary", "-"], "").status.success());
    assert!(ok(&["html", "-"], "[]").contains("No findings recorded"));
    assert_eq!(
        parsed(&["sarif", "-"], "[]")["runs"][0]["results"],
        json!([])
    );
}

#[test]
fn directory_input_and_file_publication() {
    let dir = std::env::temp_dir().join(format!("strix-export-test-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("vulnerabilities.json");
    let dest = dir.join("report.md");
    let args = [
        "markdown",
        dir.to_str().unwrap(),
        "-o",
        dest.to_str().unwrap(),
    ];
    assert!(!invoke(&args, "").status.success());
    std::fs::write(&file, "[{},").unwrap();
    assert!(!invoke(&args, "").status.success());
    assert!(!dest.exists());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    std::fs::write(&file, RICH).unwrap();
    assert!(ok(&args, "").is_empty());
    assert!(!invoke(&args, "").status.success());
    assert_eq!(
        std::fs::read_to_string(&dest).unwrap(),
        ok(&["markdown", "-"], RICH)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(dest.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    std::fs::remove_file(dest).unwrap();
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn reject_positional_rows() {
    assert!(!invoke(&["summary", "-"], r#"[["high"]]"#).status.success());
    assert!(!invoke(&["github", "-", "x"], r#"[["x","hidden"]]"#)
        .status
        .success());
}

#[test]
fn normalized_keys_are_sorted_recursively() {
    assert_eq!(
        ok(&["json", "-"], r#"[{"z":{"z":0,"a":1},"a":2}]"#),
        r#"[{"a":2,"z":{"a":1,"z":0}}]"#
    );
    assert_eq!(
        ok(&["summary", "-"], "[]"),
        r#"{"critical":0,"high":0,"low":0,"medium":0}"#
    );
}

#[test]
fn escapes_adjacent_delimiters_without_splitting_unicode() {
    let data = json!([{"title":"é\"\"雪\"", "description":"é<>&\"'雪&amp;",
        "target":"\u{feff} =1","remediation_steps":["a\"","雪"],
        "evidence":[{"a_b<&":"雪\"'"}]}])
    .to_string();
    let html = ok(&["html", "-"], &data);
    assert!(html.contains("é&lt;&gt;&amp;&quot;&#39;雪&amp;amp;"));
    assert!(html.contains("<dt>a b&lt;&amp;</dt><dd><span>雪&quot;&#39;</span>"));
    let csv = ok(&["csv", "-"], &data);
    assert!(
        csv.ends_with("\"\",\"é\"\"\"\"雪\"\"\",\"\",\"\",\"\",\"'\u{feff} =1\",\"a\"\"\n雪\"\r\n")
    );
}

#[test]
fn sarif_preserves_metadata_types_and_omits_empty_locations() {
    let input = r#"[{"id":"é","cwe":"CWE-20","cve":"ignored","cvss":7.5,"severity":"High","title":"A \"quote\""},{}]"#;
    let doc = parsed(&["sarif", "-"], input);
    assert_eq!(
        doc["runs"][0]["results"],
        json!([
            {"ruleId":"CWE-20","level":"error","message":{"text":"A \"quote\""},
             "properties":{"strix":{"id":"é","severity":"High","cvss":7.5}}},
            {"ruleId":"finding","level":"note","message":{"text":"Untitled finding"},
             "properties":{"strix":{"id":null,"severity":null,"cvss":null}}}
        ])
    );
}
