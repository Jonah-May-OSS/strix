//! Exercise the installed interface over loopback with no runtime on PATH.
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Fixture {
    dir: PathBuf,
    child: Child,
    host: String,
    auth: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

impl Fixture {
    fn start(name: &str) -> Self {
        let dir = env::temp_dir().join(format!("strix viewer {} {name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("vulnerabilities.json"), "[]").unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_strix-viewer"))
            .arg(&dir)
            .env("PATH", "")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut url = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut url)
            .unwrap();
        let (host, token) = url
            .trim()
            .strip_prefix("http://")
            .unwrap()
            .split_once("/#token=")
            .unwrap();
        assert!(host.starts_with("127.0.0.1:"));
        assert_eq!(token.len(), 64);
        Self {
            dir,
            child,
            host: host.to_string(),
            auth: format!("Authorization: Bearer {token}\r\n"),
        }
    }

    fn fetch(&self, path: &str, headers: &str, status: u16) -> (String, Vec<u8>) {
        let mut stream = TcpStream::connect(&self.host).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.0\r\nHost: {}\r\n{headers}Connection: close\r\n\r\n",
            self.host
        )
        .unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).unwrap();
        let pos = data.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&data[..pos]).to_string();
        assert_eq!(
            head.split_whitespace().nth(1).unwrap(),
            status.to_string(),
            "{head}"
        );
        (head, data[pos + 4..].to_vec())
    }

    fn get(&self, path: &str) -> Value {
        serde_json::from_slice(&self.fetch(path, &self.auth, 200).1).unwrap()
    }
}

#[test]
fn private_embedded_viewer() {
    let f = Fixture::start("access");
    let (headers, body) = f.fetch("/", "", 200);
    assert!(headers.contains("frame-ancestors 'none'"));
    let html = String::from_utf8(body).unwrap();
    assert!(html.contains("data-offline"));
    let script = html
        .split("src=\".")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert!(!f.fetch(script, "", 200).1.is_empty());
    f.fetch("/api/findings", "", 403);
    f.fetch("/api/run?run=other", &f.auth, 400);
    f.fetch("/api/findings?page=-1", &f.auth, 400);
    f.fetch("/api/approvals", &f.auth, 404);
    f.fetch("/vulnerabilities.json", &f.auth, 404);
    assert_eq!(f.get("/api/run?viewer=1")["finished"], true);
    fs::create_dir(f.dir.join(".state")).unwrap();
    fs::write(
        f.dir.join(".state/agents.json"),
        r#"{"statuses":{"root":"completed"}}"#,
    )
    .unwrap();
    fs::write(
        f.dir.join("run.json"),
        r#"{"user_instruction":"Fixture","status":"running"}"#,
    )
    .unwrap();
    assert_eq!(f.get("/api/run?viewer=1")["viewer_agent_count"], 1);
    assert_eq!(
        f.get("/api/transcript")["events"][0]["data"]["content"],
        "Fixture"
    );
    fs::write(f.dir.join("penetration_test_report.md"), "# Notes").unwrap();
    assert_eq!(f.get("/api/report")["markdown"], "# Notes");
}

#[test]
fn stable_pages_and_large_unicode_detail() {
    let f = Fixture::start("offsets");
    let mut rows: Vec<_> = (0..51)
        .map(|n| json!({"title":n.to_string(),"severity":"info"}))
        .collect();
    rows[0]["description"] = json!("λ".repeat(90000));
    rows.push(json!({"id":"résumé &+","severity":" HIGH ","title":"First"}));
    let text = serde_json::to_string_pretty(&rows)
        .unwrap()
        .replace('\n', "\r\n");
    fs::write(
        f.dir.join("vulnerabilities.json"),
        format!("\u{feff}{text}"),
    )
    .unwrap();
    let counts = f.get("/api/findings?page=0");
    assert_eq!(
        counts["counts"],
        json!({"low":51,"medium":0,"high":1,"critical":0})
    );
    assert_eq!(counts["items"], json!([]));
    let page = f.get("/api/findings?page=1&selected=vuln-1");
    assert_eq!(page["items"].as_array().unwrap().len(), 50);
    assert_eq!(page["items"][0]["title"], "First");
    assert_eq!(page["items"][1]["title"], "0");
    assert!(page["items"][1].get("description").is_none());
    assert_eq!(page["detail"]["description"], rows[0]["description"]);
    let last = f.get("/api/findings?page=90&selected=r%C3%A9sum%C3%A9+%26%2B");
    assert_eq!(last["page"], 2);
    assert_eq!(last["items"][1]["title"], "50");
    assert_eq!(last["detail"]["title"], "First");
}

#[test]
fn invalidate_and_recover() {
    let f = Fixture::start("changes");
    let path = "/api/findings?page=1";
    let (headers, _) = f.fetch(path, &f.auth, 200);
    let etag = headers
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .unwrap();
    let conditional = format!("If-None-Match: {etag}\r\n");
    f.fetch(path, &conditional, 403);
    let headers = format!("{}{conditional}", f.auth);
    assert!(f.fetch(path, &headers, 304).1.is_empty());
    let file = f.dir.join("vulnerabilities.json");
    for invalid in ["[", "[{}", "[{},]", "[{} {}]", "[] trailing", "[null]"] {
        fs::write(&file, invalid).unwrap();
        f.fetch(path, &headers, 503);
    }
    fs::write(&file, r#"[{"title":"recovered"}]"#).unwrap();
    let (_, body) = f.fetch(path, &headers, 200);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["total"], 1);
}
