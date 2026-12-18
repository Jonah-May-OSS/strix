use serde_json::{json, Value};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};
struct Fixture(PathBuf);
impl Fixture {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("report-{}-{name}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let run = root.join("example");
        fs::create_dir(&run).unwrap();
        fs::write(run.join("run.json"),r#"{"run_name":"Inventory","status":"completed","end_time":"now","targets_info":[{"original":"demo.invalid"}]}"#).unwrap();
        fs::write(
            run.join("vulnerabilities.json"),
            include_str!("../example.json"),
        )
        .unwrap();
        Self(root)
    }
    fn invoke(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_strix-report"))
            .args(args)
            .current_dir(&self.0)
            .env_remove("JIRA_API_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .env("STRIX_PDF_PASSWORD", "Only-for-Tests-001")
            .output()
            .unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        let result = self.invoke(args);
        assert!(
            result.status.success(),
            "{:?}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice(&result.stdout).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn select_export_and_search() {
    let f = Fixture::new("history");
    let runs = f.json(&["list", "."]);
    assert_eq!(runs[0]["findings"], 2);
    assert_eq!(
        f.json(&["search", "ARCHIVED", "."])[0]["matching_findings"],
        1
    );
    assert_eq!(
        f.json(&["search", "demo.invalid", "."])[0]["name"],
        "example"
    );
    assert_eq!(f.json(&["search", "absent", "."]), json!([]));
    assert_eq!(
        f.json(&["export", "summary", "example"]),
        f.json(&["summary", "example"])
    );
    assert!(!f
        .invoke(&["export", "github", "example", "demo-001"])
        .status
        .success());
}

#[test]
fn bind_review_to_destination_and_content() {
    let f = Fixture::new("tickets");
    for args in [
        vec!["github", "example", "demo-001", "--repo", "demo/reports"],
        vec![
            "jira",
            "example",
            "demo-001",
            "--project",
            "OPS",
            "--site",
            "demo.atlassian.net",
        ],
    ] {
        let preview = f.invoke(&args);
        assert!(preview.status.success());
        let value: Value = serde_json::from_slice(&preview.stdout).unwrap();
        assert!(value["url"].as_str().unwrap().starts_with("https://"));
        let err = String::from_utf8(preview.stderr).unwrap();
        let digest = err.split_whitespace().last().unwrap();
        assert_eq!(digest.len(), 64);
        let mut changed = args.clone();
        *changed.last_mut().unwrap() = if args[0] == "github" {
            "demo/other"
        } else {
            "other.atlassian.net"
        };
        changed.extend(["--submit", digest]);
        let response = f.invoke(&changed);
        assert!(String::from_utf8_lossy(&response.stderr).contains("preview mismatch"));
        changed = args.clone();
        changed[2] = "demo-002";
        changed.extend(["--submit", digest]);
        assert!(String::from_utf8_lossy(&f.invoke(&changed).stderr).contains("preview mismatch"));
    }
    assert!(!f
        .invoke(&["github", "example", "demo-001", "--repo", "bad/.."])
        .status
        .success());
    assert!(!f
        .invoke(&[
            "jira",
            "example",
            "demo-001",
            "--project",
            "OPS",
            "--site",
            "wrong.example"
        ])
        .status
        .success());
}

#[test]
fn pdf_requires_password_and_publishes_only_complete_output() {
    let f = Fixture::new("pdf");
    let args = ["export", "pdf", "example", "-o", "out.pdf"];
    let dest = f.0.join("out.pdf");
    let status = Command::new(env!("CARGO_BIN_EXE_strix-report"))
        .args(args)
        .current_dir(&f.0)
        .env_remove("STRIX_PDF_PASSWORD")
        .output()
        .unwrap();
    assert!(!status.status.success());
    assert!(!dest.exists());
    fs::write(
        f.0.join("example/penetration_test_report.md"),
        "Résumé of inventory\n".repeat(130),
    )
    .unwrap();
    let result = f.invoke(&args);
    assert!(
        result.status.success(),
        "{:?}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut doc = lopdf::Document::load(&dest).unwrap();
    assert!(doc.is_encrypted());
    assert!(doc.decrypt("wrong").is_err());
    let doc = lopdf::Document::load_with_password(&dest, "Only-for-Tests-001").unwrap();
    assert!(doc.get_pages().len() >= 3);
    assert!(!f.invoke(&args).status.success());
    fs::remove_file(&dest).unwrap();
    fs::write(f.0.join("example/vulnerabilities.json"), "[{}] junk").unwrap();
    assert!(!f.invoke(&args).status.success());
    assert!(!dest.exists());
}

#[test]
fn pdf_private_pipes() {
    use std::{io::Write, process::Stdio};
    let f = Fixture::new("pipes");
    let pipe = |path: &str, password: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_strix-report"))
            .current_dir(&f.0)
            .args(["pdf", path, "--password-stdin", "-o", "-"])
            .env_remove("STRIX_PDF_PASSWORD")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Conflicting stdin sources are rejected during argument parsing.
        // The child may close the pipe before the parent writes any bytes.
        if let Err(err) = child.stdin.take().unwrap().write_all(password) {
            assert_eq!(path, "-");
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        }
        child.wait_with_output().unwrap()
    };
    for (input, password) in [("example", "short"), ("-", "private-test-value")] {
        let result = pipe(input, password.as_bytes());
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(!error.contains(password));
        if input == "-" {
            assert!(error.contains("cannot read password and findings from the same input"));
        }
    }
    fs::remove_file(f.0.join("example/vulnerabilities.json")).unwrap();
    let result = pipe("example", b"private-test-value\r\n");
    assert!(result.status.success());
    let mut doc = lopdf::Document::load_mem(&result.stdout).unwrap();
    assert!(doc.is_encrypted());
    doc.decrypt("private-test-value").unwrap();
    assert!(!f.0.join("-").exists());
}

#[test]
fn bundle_rebuilds_index_and_preserves_saved_artifacts() {
    let f = Fixture::new("bundle");
    let run = f.0.join("example");
    let dest = f.0.join("saved");
    let args = ["export", "bundle", "example", "-o", "saved"];
    fs::write(run.join("vulnerabilities.json"),r#"[{"id":"b","title":"Older","severity":"low"},{"id":"a","title":"=demo","severity":"critical"}]"#).unwrap();
    fs::write(run.join(".state"), "private").unwrap();
    let original = r#"{"version":"2.1.0","runs":[{"properties":{"custom":true}}]}"#;
    fs::write(run.join("findings.sarif"), original).unwrap();
    assert!(f.invoke(&args).status.success());
    assert!(!dest.join(".state").exists());
    assert!(dest.join("vulnerabilities/b.md").is_file());
    assert_eq!(
        fs::read_to_string(dest.join("findings.sarif")).unwrap(),
        original
    );
    let csv = fs::read_to_string(dest.join("vulnerabilities.csv")).unwrap();
    assert!(csv
        .lines()
        .nth(1)
        .unwrap()
        .contains("\"a\",\"'=demo\",\"CRITICAL\""));
    assert_eq!(f.json(&["json", "saved"]), f.json(&["json", "example"]));
    assert!(!f.invoke(&args).status.success());
    assert!(dest.join("findings.html").is_file());
}

#[test]
fn bundle_rejects_unsafe_or_incomplete_input() {
    let f = Fixture::new("bundle-errors");
    let run = f.0.join("example");
    let args = ["export", "bundle", "example", "-o", "saved"];
    for data in [
        r#"[{"id":"../bad"}]"#,
        r#"[{"id":"COM1"}]"#,
        r#"[{"id":"a"},{"id":"A"}]"#,
        r#"[{"id":"a"}] trailing"#,
    ] {
        fs::write(run.join("vulnerabilities.json"), data).unwrap();
        assert!(!f.invoke(&args).status.success());
        assert!(!f.0.join("saved").exists());
    }
    fs::write(run.join("vulnerabilities.json"), "[]").unwrap();
    assert!(f.invoke(&args).status.success());
    let sarif: Value =
        serde_json::from_slice(&fs::read(f.0.join("saved/findings.sarif")).unwrap()).unwrap();
    assert_eq!(sarif["runs"][0]["results"], json!([]));
}

#[test]
fn fonts_follow_the_text() {
    let f = Fixture::new("fonts");
    for (tag, title) in [
        ("latin", "Résumé — € “review”"),
        ("mixed", "Résumé Δοκιμή пример"),
    ] {
        fs::write(
            f.0.join("example/vulnerabilities.json"),
            json!([{"id":"a","title":title}]).to_string(),
        )
        .unwrap();
        let result = f.invoke(&["pdf", "example", "-o", tag]);
        assert!(result.status.success());
        let doc = lopdf::Document::load_with_password(f.0.join(tag), "Only-for-Tests-001").unwrap();
        let fonts = doc.get_page_fonts(doc.get_pages()[&1]).unwrap();
        let text = doc.extract_text(&[1]).unwrap();
        if tag == "latin" {
            assert_eq!(fonts.len(), 2);
            assert!(fonts.contains_key(b"F".as_slice()));
            assert_eq!(
                fonts[b"B".as_slice()]
                    .get(b"BaseFont")
                    .unwrap()
                    .as_name()
                    .unwrap(),
                b"Helvetica-Bold"
            );
        }
        if tag == "mixed" && !cfg!(feature = "unicode-font") {
            assert!(text.contains(r"\u{394}"), "{text:?}");
        } else {
            assert!(text.contains(title), "{text:?}");
        }
        let embedded = doc
            .objects
            .values()
            .any(|o| o.as_dict().is_ok_and(|d| d.has(b"FontFile2")));
        assert_eq!(embedded, tag == "mixed" && cfg!(feature = "unicode-font"));
        if !embedded {
            assert!(fs::metadata(f.0.join(tag)).unwrap().len() < 10000);
        }
    }
}

#[test]
fn viewer_data_is_scoped_and_preserves_saved_content() {
    let f = Fixture::new("saved-data");
    let run = f.0.join("example");
    fs::create_dir(run.join(".state")).unwrap();
    fs::write(
        run.join(".state/agents.json"),
        r#"{"statuses":{"a":"done","b":"done"}}"#,
    )
    .unwrap();
    fs::write(run.join("penetration_test_report.md"), "Inventory — résumé").unwrap();
    let get = |kind| f.json(&["viewer-data", kind, "example"]);
    assert_eq!(get("report")["markdown"], "Inventory — résumé");
    assert_eq!(get("run")["finished"], true);
    assert!(get("run").get("viewer_agent_count").is_none());
    assert_eq!(get("viewer")["viewer_agent_count"], 2);
    assert_eq!(get("vulnerabilities"), f.json(&["json", "example"]));
    let history = f.json(&["viewer-data", "history", "."]);
    assert_eq!(history["count"], 1);
    assert_eq!(history["runs"][0]["target"], "demo.invalid");
    assert_eq!(history["runs"][0]["severity_counts"]["medium"], 1);
    assert!(history["runs"][0].get("targets_info").is_none());
    assert!(!f
        .invoke(&["viewer-data", "../run.json", "example"])
        .status
        .success());
}

#[test]
fn invalid_unicode_cannot_publish_partial_pdf() {
    let fixture = Fixture::new("unicode-error");
    fs::write(
        fixture.0.join("example/vulnerabilities.json"),
        r#"[{},{"title":"\ud800"}]"#,
    )
    .unwrap();
    let result = fixture.invoke(&["pdf", "example", "-o", "invalid.pdf"]);
    assert!(!result.status.success());
    assert!(!fixture.0.join("invalid.pdf").exists());
}

#[test]
fn saved_summary_labels_require_a_terminal_status_and_end_time() {
    let f = Fixture::new("labels");
    let path = f.0.join("example/run.json");
    for (status, end, label, finished) in [
        ("completed", "now", "[#22c55e]finished[/]", true),
        ("failed", "now", "[#ef4444]failed[/]", true),
        ("interrupted", "now", "[#eab308]interrupted[/]", true),
        ("stopped", "now", "[#eab308]stopped[/]", true),
        ("running", "now", "[#eab308]live[/]", false),
        ("completed", "", "[#eab308]live[/]", false),
    ] {
        fs::write(&path,json!({"status":status,"end_time":end,"finished":!finished,"state_label":"untrusted","extra":42}).to_string()).unwrap();
        let row = f.json(&["viewer-data", "display", "example"]);
        assert_eq!(row["finished"], finished);
        assert_eq!(row["state_label"], label);
        assert_eq!(row["extra"], 42);
    }
    fs::write(&path, "").unwrap();
    assert_eq!(
        f.json(&["viewer-data", "run", "example"])["finished"],
        false
    );
}

#[test]
fn summary_listing_uses_instruction_then_highest_severity_and_handles_damage() {
    let f = Fixture::new("summaries");
    let dir = f.0.join("example");
    let list = || f.json(&["viewer-data", "summaries", "."])[0].clone();
    fs::write(dir.join("vulnerabilities.json"),r#"[{"severity":"low","title":"minor"},{"severity":"critical","title":"First on x via y"},{"severity":"critical","title":"Second"}]"#).unwrap();
    let first = list();
    assert_eq!(first["title"], "First");
    assert_eq!(first["findings"], 3);
    assert_eq!(first["target"], "demo.invalid");
    fs::write(
        dir.join("run.json"),
        r#"{"instruction":"  task\nmore","targets_info":[{"original":"a"},{},{"original":"b"}]}"#,
    )
    .unwrap();
    let second = list();
    assert_eq!(second["target"], "a +1 more");
    assert_eq!(second["title"], "task");
    fs::write(
        dir.join("run.json"),
        r#"{"workspace_mount":"demo","instruction":"  "}"#,
    )
    .unwrap();
    assert_eq!(list()["target"], "demo (workspace)");
    fs::write(dir.join("run.json"), "{").unwrap();
    fs::write(dir.join("vulnerabilities.json"), "[]bad").unwrap();
    let broken = list();
    assert_eq!(broken["status"], "unknown");
    assert_eq!(broken["findings"], 0);
    assert_eq!(broken["title"], "");
}

#[test]
fn ticket_cli_requires_explicit_destinations_and_only_accepts_ticket_operations() {
    let f = Fixture::new("ticket-options");
    for args in [
        vec!["ticket", "github", "example", "demo-001"],
        vec!["ticket", "jira", "example", "demo-001", "--project", "OPS"],
        vec![
            "ticket",
            "jira",
            "example",
            "demo-001",
            "--site",
            "demo.atlassian.net",
        ],
        vec![
            "ticket",
            "github",
            "example",
            "demo-001",
            "--site",
            "demo.atlassian.net",
        ],
        vec![
            "ticket",
            "github",
            "example",
            "demo-001",
            "--repo",
            "org/demo",
            "--repo",
            "org/other",
        ],
        vec![
            "ticket", "github", "example", "demo-001", "--repo", "org/demo", "-o", "out",
        ],
        vec![
            "ticket", "github", "example", "demo-001", "--repo", "--submit",
        ],
        vec!["ticket", "deliver", "example", "--submit"],
        vec!["ticket", "viewer-data", "run", "example"],
        vec!["ticket", "export", "json", "example"],
        vec!["ticket"],
    ] {
        let result = f.invoke(&args);
        assert_eq!(result.status.code(), Some(2), "{args:?}");
        assert!(result.stdout.is_empty());
    }
    assert!(!f.0.join("out").exists());
    for args in [
        vec!["ticket", "--help"],
        vec!["ticket", "github", "-h"],
        vec!["ticket", "jira", "--help"],
    ] {
        let result = f.invoke(&args);
        assert!(result.status.success());
        assert!(String::from_utf8_lossy(&result.stdout).contains("--submit SHA256"));
    }
}

#[test]
fn ticket_previews_match_the_native_api_and_bind_content_without_credentials() {
    use sha2::{Digest, Sha256};
    let f = Fixture::new("ticket-app");
    let report = f.0.join("example/vulnerabilities.json");
    fs::write(&report,r#"[{"id":"one","title":"Update dependency \u2014 R\u00e9sum\u00e9","cvss":0,"severity":"low","description":"One\n![image](https://example.org)","remediation_steps":["Upgrade","Verify"],"poc_script_code":"OMIT_SCRIPT","evidence":"OMIT_EVIDENCE"},{"id":"two","title":"OMIT_OTHER"}]"#).unwrap();
    for args in [
        vec!["github", "example", "one", "--repo", "org/demo"],
        vec![
            "jira",
            "example/vulnerabilities.json",
            "one",
            "--site",
            "demo.atlassian.net",
            "--project",
            "SEC",
            "--issue-type",
            "Bug",
        ],
    ] {
        let direct = f.invoke(&args);
        let mut app = vec!["ticket"];
        app.extend_from_slice(&args);
        let preview = f.invoke(&app);
        assert!(preview.status.success());
        assert_eq!(preview.stdout, direct.stdout);
        assert_eq!(preview.stderr, direct.stderr);
        assert!(!String::from_utf8_lossy(&preview.stdout).contains("OMIT_"));
        let draft: Value = serde_json::from_slice(&preview.stdout).unwrap();
        if args[0] == "github" {
            assert_eq!(draft["url"], "https://api.github.com/repos/org/demo/issues");
            let body = draft["payload"]["body"].as_str().unwrap();
            assert!(body.contains("\n    ![image]"));
            assert!(body.contains("Upgrade\n    Verify"));
        } else {
            assert_eq!(draft["url"], "https://demo.atlassian.net/rest/api/3/issue");
            let fields = &draft["payload"]["fields"];
            assert_eq!(fields["project"], json!({"key":"SEC"}));
            assert_eq!(fields["issuetype"]["name"], "Bug");
            assert_eq!(fields["description"]["type"], "doc");
            assert_eq!(fields["description"]["version"], 1);
        }
        let err = String::from_utf8(preview.stderr).unwrap();
        let digest = err.split_whitespace().last().unwrap();
        let body = preview.stdout.trim_ascii_end();
        assert_eq!(digest, format!("{:x}", Sha256::digest(body)));
        let invalid = "0".repeat(64);
        let mut wrong = app.clone();
        wrong.extend(["--submit", &invalid]);
        let rejected = f.invoke(&wrong);
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("preview mismatch"));
        app.extend(["--submit", digest]);
        assert_eq!(f.invoke(&app).status.code(), Some(1));
        let old = fs::read_to_string(&report).unwrap();
        fs::write(&report, old.replace("Update dependency", "Changed")).unwrap();
        assert!(String::from_utf8_lossy(&f.invoke(&app).stderr).contains("preview mismatch"));
        fs::write(&report, old).unwrap();
    }
}

#[test]
fn ticket_cli_handles_literals_and_rejects_bad_sites_and_records() {
    let f = Fixture::new("ticket-input");
    let path = f.0.join("-report");
    fs::write(&path, r#"[{"id":"--submit","title":"Literal"}]"#).unwrap();
    let args = [
        "ticket",
        "github",
        "--repo=org/demo",
        "--",
        "-report",
        "--submit",
    ];
    assert_eq!(f.json(&args)["payload"]["title"], "Literal");
    for site in [
        "demo.atlassian.net@other.example",
        "demo.atlassian.net/other",
        "localhost",
    ] {
        assert_eq!(
            f.invoke(&[
                "ticket",
                "jira",
                "--site",
                site,
                "--project=SEC",
                "--",
                "-report",
                "--submit"
            ])
            .status
            .code(),
            Some(1)
        );
    }
    for invalid in [
        "[]",
        "{}",
        "invalid",
        r#"[{"id":"--submit"},{"id":"--submit"}]"#,
    ] {
        fs::write(&path, invalid).unwrap();
        assert_eq!(f.invoke(&args).status.code(), Some(1));
    }
}

#[test]
fn locked_history_counts_only_and_names_do_not_read_records() {
    let f = Fixture::new("private-history");
    fs::create_dir(f.0.join("broken")).unwrap();
    fs::write(f.0.join("broken/run.json"), "{").unwrap();
    assert_eq!(
        f.json(&["viewer-data", "locked", "."]),
        json!({"locked":true,"count":2,"runs":[]})
    );
    assert_eq!(
        f.json(&["viewer-data", "names", "."])
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        f.json(&["viewer-data", "history", "missing"]),
        json!({"locked":false,"count":0,"runs":[]})
    );
    assert!(!f.invoke(&["viewer-data", "history", "."]).status.success());
    fs::write(f.0.join("broken/run.json"), r#"{"status":"running"}"#).unwrap();
    fs::write(
        f.0.join("broken/vulnerabilities.json"),
        r#"[{"severity":"info"}]"#,
    )
    .unwrap();
    let data = f.json(&["viewer-data", "history", "."]);
    assert_eq!(data["count"], 2);
    let run = data["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "broken")
        .unwrap();
    assert_eq!(run["severity_counts"]["low"], 1);
}

#[test]
fn saved_summary_order_metadata_and_resume_flags() {
    use std::time::{Duration, UNIX_EPOCH};
    let f = Fixture::new("ordered-summaries");
    let base = f.0.join("strix_runs");
    let list = || f.json(&["viewer-data", "summaries", "strix_runs"]);
    assert_eq!(list(), json!([]));
    let add = |name: &str, raw: &str, modified: u64, state: bool| {
        let path = base.join(name);
        fs::create_dir_all(&path).unwrap();
        let record = path.join("run.json");
        fs::write(&record, raw).unwrap();
        fs::File::options()
            .write(true)
            .open(record)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(modified))
            .unwrap();
        if state {
            fs::create_dir(path.join(".state")).unwrap();
            fs::write(path.join(".state/agents.json"), "never read").unwrap();
        }
    };
    add(
        "older",
        r#"{"status":"completed","start_time":"a","end_time":"b","targets_info":[{"original":"https://example.com"}]}"#,
        1000,
        true,
    );
    fs::write(base.join("older/vulnerabilities.json"), "[{},{}]").unwrap();
    add(
        "newer",
        r#"{"status":"interrupted","start_time":"c","targets_info":[{"original":"https://example.com"},{"original":"https://api.example.com"}]}"#,
        3000,
        true,
    );
    fs::create_dir(base.join("not-a-run")).unwrap();
    add(
        "no-state",
        r#"{"status":"failed","instruction":" \n "}"#,
        900,
        false,
    );
    add("broken", "{not json", 800, true);
    add("array", "[]", 700, true);
    let rows = list();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for (row, (name, flag)) in rows.iter().zip([
        ("newer", true),
        ("older", true),
        ("no-state", false),
        ("broken", true),
        ("array", true),
    ]) {
        assert_eq!(row["run_name"], name);
        assert_eq!(row["resumable"], flag);
    }
    assert_eq!(rows[0]["target"], "https://example.com +1 more");
    assert_eq!(rows[0]["started_at"], "c");
    assert_eq!(rows[0]["ended_at"], "");
    assert_eq!(rows[0]["status"], "interrupted");
    assert_eq!(rows[0]["findings"], 0);
    assert_eq!(rows[1]["target"], "https://example.com");
    assert_eq!(rows[1]["ended_at"], "b");
    assert_eq!(rows[1]["findings"], 2);
    assert_eq!(rows[2]["target"], "");
    assert_eq!(rows[3]["status"], "unknown");
    assert_eq!(rows[3]["target"], "");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(base.join("older/.state"), base.join("no-state/.state"))
            .unwrap();
        assert_eq!(list()[2]["resumable"], false);
    }
}

#[test]
fn summary_fallbacks_and_streaming_match_small_records() {
    let f = Fixture::new("summary-fallbacks");
    let dir = f.0.join("example");
    let list = || f.json(&["viewer-data", "summaries", "."])[0].clone();
    let record = dir.join("run.json");
    fs::write(
        &record,
        r#"{"workspace_mount":"/home/me/app","targets_info":[]}"#,
    )
    .unwrap();
    assert_eq!(list()["target"], "/home/me/app (workspace)");
    fs::write(
        &record,
        r#"{"user_instruction":"focus on auth\nand billing"}"#,
    )
    .unwrap();
    let row = list();
    assert_eq!(row["target"], "focus on auth");
    assert_eq!(row["title"], "focus on auth");
    let roster = json!([{"name":"local_fs","tool_count":3,"dead":false},{"name":"db","tool_count":7,"dead":true}]);
    fs::write(&record, json!({"mcp_connection_status":roster}).to_string()).unwrap();
    assert_eq!(
        f.json(&["viewer-data", "display", "example"])["mcp_connection_status"],
        roster
    );
    let path = dir.join("vulnerabilities.json");
    let mut rows =
        json!([{"severity":"low","title":"First"},{"severity":"high","title":"Second (extra)"}]);
    fs::write(&path, rows.to_string()).unwrap();
    let small = list();
    assert_eq!(small["findings"], 2);
    assert_eq!(small["title"], "Second");
    rows[0]["description"] = json!("x".repeat(4 * 1024 * 1024));
    let big = rows.to_string();
    fs::write(&path, &big).unwrap();
    assert_eq!(small, list());
    fs::write(&path, big + "trailing").unwrap();
    let damaged = list();
    assert_eq!(damaged["findings"], 0);
    assert_eq!(damaged["title"], "");
}

#[test]
fn installed_report_dispatch_cannot_invoke_private_workers() {
    let f = Fixture::new("public");
    for worker in [
        "shell-completions",
        "history-picker",
        "tui-history",
        "terminal-projection",
        "terminal-stats",
        "deliver",
        "viewer-launch",
        "viewer-serve",
        "viewer-pages",
        "viewer-data",
        "viewer-relay",
        "viewer-auth",
        "publish-artifact",
        "run-records",
        "private-history",
        "display-policy",
        "local-policy",
        "wallet-bridge",
        "update-download",
        "update-metadata",
        "analytics-submit",
        "cli-identity",
        "public-report",
        "future-worker",
    ] {
        let out = f.invoke(&["public-report", worker]);
        assert_eq!(out.status.code(), Some(2), "{worker}");
        assert!(out.stdout.is_empty(), "{worker}");
    }
    for args in [
        &["--help"][..],
        &["--version"],
        &["list", "."],
        &["summary", "example"],
        &["export", "summary", "example"],
        &["ticket", "github", "--help"],
    ] {
        let wrapped = f.invoke(&[&["public-report"][..], args].concat());
        let direct = f.invoke(args);
        assert!(wrapped.status.success(), "{args:?}");
        assert_eq!(wrapped.stdout, direct.stdout);
    }
}

#[test]
fn viewer_relay_rejects_invalid_input_without_disclosing_private_fields() {
    use std::{io::Write, process::Stdio};
    let request = |body: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_strix-report"))
            .arg("viewer-relay")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(body).unwrap();
        let output = child.wait_with_output().unwrap();
        for stream in [&output.stderr, &output.stdout] {
            let text = String::from_utf8_lossy(stream);
            assert!(!text.contains("private sample"));
            assert!(!text.contains("example@example.invalid"));
        }
        output
    };
    let mut body = json!({"app_url":"http://example.invalid","strict":true,
        "action":{"kind":"feedback","email":"example@example.invalid","message":"private sample"}});
    let out = request(body.to_string().as_bytes());
    assert!(out.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({"error":"unavailable"})
    );
    body["extra"] = json!(true);
    for invalid in [
        b"{}".to_vec(),
        vec![b'x'; 65537],
        serde_json::to_vec(&body).unwrap(),
    ] {
        let result = request(&invalid);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn encrypted_pdf_preserves_saved_sections_and_prefers_final_copy() {
    let f = Fixture::new("saved-sections");
    let run = f.0.join("example");
    fs::write(run.join("run.json"),json!({
        "run_name":"Inventory review","targets_info":[{"original":"catalog.example.invalid"}],
        "status":"completed","scan_mode":"review",
        "start_time":"2026-12-01T10:00:00Z","end_time":"2026-12-01T11:30:00Z",
        "scan_results":{"executive_summary":"Archived inventory","methodology":"Records sampled",
        "technical_analysis":"Category review","recommendations":"Keep a retention log"}
    }).to_string()).unwrap();
    fs::write(
        run.join("vulnerabilities.json"),
        json!([{"id":"a","title":"One item","description":"****** <b><i></b></i>"}]).to_string(),
    )
    .unwrap();
    let render = || {
        let result = f.invoke(&["pdf", "example", "-o", "-"]);
        assert!(
            result.status.success(),
            "{:?}",
            String::from_utf8_lossy(&result.stderr)
        );
        let doc = lopdf::Document::load_mem_with_options(
            &result.stdout,
            lopdf::LoadOptions::with_password("Only-for-Tests-001"),
        )
        .unwrap();
        doc.extract_text(&doc.get_pages().into_keys().collect::<Vec<_>>())
            .unwrap()
    };
    let text = render();
    for item in [
        "Inventory review",
        "catalog.example.invalid",
        "Archived inventory",
        "Records sampled",
        "Category review",
        "Keep a retention log",
        "****** <b><i></b></i>",
        "2026-12-01T11:30:00Z",
        "Duration: 1h 30m 0s",
    ] {
        assert!(text.contains(item), "missing {item:?} in {text:?}");
    }
    fs::write(
        run.join("penetration_test_report.md"),
        "# Final approved copy",
    )
    .unwrap();
    let text = render();
    assert!(text.contains("Final approved copy"));
    assert!(!text.contains("Archived inventory"));
}

#[test]
fn all_saved_views_redact_legacy_connections_without_rewriting_inputs() {
    let f = Fixture::new("legacy-rosters");
    let file = f.0.join("example/run.json");
    let legacy = json!({"status":"completed","mcp_connections":["local",{"token":"private"}],
        "mcp_connection_status":[{"name":"local","url":"private","config":{"key":"private"}}]})
    .to_string();
    fs::write(&file, &legacy).unwrap();
    for kind in ["run", "viewer", "display"] {
        let data = f.json(&["viewer-data", kind, "example"]);
        assert_eq!(data["mcp_connections"], json!(["local"]));
        assert!(!data.to_string().contains("private"));
    }
    assert_eq!(fs::read_to_string(file).unwrap(), legacy);
}
