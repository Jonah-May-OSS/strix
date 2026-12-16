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
