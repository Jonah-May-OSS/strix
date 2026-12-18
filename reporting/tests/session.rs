//! Exercise the real private pipe, embedded UI, and HTTP authorization boundary.
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, ChildStdout, Command, Stdio},
    time::Duration,
};

struct Viewer {
    child: Child,
    output: BufReader<ChildStdout>,
    dir: PathBuf,
    address: String,
    link: String,
    cookie: String,
}
impl Drop for Viewer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}
struct Reply {
    status: u16,
    headers: String,
    body: String,
}
impl Reply {
    fn field(&self, name: &str) -> Option<&str> {
        self.headers
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}
impl Viewer {
    fn start() -> Self {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let dir =
            std::env::temp_dir().join(format!("strix-session-{:x}", u128::from_le_bytes(nonce)));
        for name in ["example", "other"] {
            let run = dir.join("strix_runs").join(name);
            fs::create_dir_all(&run).unwrap();
            fs::write(
                run.join("run.json"),
                json!({"run_name":name,"status":"completed","end_time":"now"}).to_string(),
            )
            .unwrap();
            fs::write(run.join("vulnerabilities.json"), "[]").unwrap();
            fs::write(run.join("penetration_test_report.md"), "saved report").unwrap();
        }
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_strix-report"))
            .arg("viewer-serve")
            .current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut viewer = Self {
            child,
            output,
            dir,
            address: String::new(),
            link: String::new(),
            cookie: String::new(),
        };
        let options = json!({"args":["example","--port",port.to_string(),"--no-open"],"private_dir":viewer.dir,"analytics":null,"pqc":"1"});
        viewer.send(options);
        let plan = viewer.message();
        assert_eq!(plan["open_browser"], false);
        let message = plan["message"].as_str().unwrap();
        assert!(message.starts_with("\nServing example (finished) at:\n"));
        assert!(message.contains(plan["url"].as_str().unwrap()));
        assert!(message.contains("Keep this link private."));
        assert!(!message.contains("[/]"));
        let (address, link) = plan["url"]
            .as_str()
            .unwrap()
            .strip_prefix("http://")
            .unwrap()
            .split_once('/')
            .unwrap();
        assert_ne!(address, occupied.local_addr().unwrap().to_string());
        viewer.address = address.to_string();
        viewer.link = format!("/{link}");
        let page = viewer.get(&viewer.link);
        assert!(page.body.contains("<html") && !page.body.contains("data-offline"));
        let cookie = page.field("set-cookie").unwrap();
        assert!(cookie.contains("HttpOnly; SameSite=Strict"));
        viewer.cookie = cookie.split(';').next().unwrap().to_string();
        viewer
    }
    fn message(&mut self) -> Value {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
    fn send(&mut self, value: Value) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{value}").unwrap();
    }
    fn request(&self, path: &str, cookie: &str, previous: &str, body: Option<&str>) -> Reply {
        let mut stream = TcpStream::connect(&self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.unwrap_or("");
        write!(stream,"{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nCookie: {cookie}\r\nIf-None-Match: {previous}\r\nContent-Length: {}\r\n\r\n{body}",self.address,body.len()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
        let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        Reply {
            status,
            headers: headers.to_owned(),
            body: body.to_owned(),
        }
    }
    fn get(&self, path: &str) -> Reply {
        self.request(path, &self.cookie, "none", None)
    }
    fn post(&self, path: &str, body: Value) -> Reply {
        self.request(path, &self.cookie, "none", Some(&body.to_string()))
    }
}

#[test]
fn cookie_and_history_gates_precede_conditional_reads() {
    let v = Viewer::start();
    let (_, token) = v.cookie.split_once('=').unwrap();
    for path in [
        "/",
        "/?token=wrong",
        "/deep/link",
        &format!("/?token={token}&token="),
        &format!("/?token={token}&token={token}"),
    ] {
        let page = v.get(path);
        assert_eq!(page.field("x-frame-options"), Some("DENY"));
        assert_eq!(page.field("referrer-policy"), Some("no-referrer"));
        assert_eq!(page.field("cache-control"), Some("private, no-store"));
        assert_eq!(page.field("x-content-type-options"), Some("nosniff"));
        assert_eq!(
            page.field("content-security-policy"),
            Some("frame-ancestors 'none'; base-uri 'none'")
        );
        assert!(page.field("set-cookie").is_none());
    }
    for path in [
        "/api/run",
        "/api/run?viewer=1",
        "/api/findings",
        "/api/report",
        "/api/vulnerabilities",
        "/api/transcript",
    ] {
        let first = v.get(path);
        assert_eq!(first.status, 200, "{path} {}", first.body);
        let tag = first.field("etag").unwrap();
        assert_eq!(v.request(path, "wrong", tag, None).status, 403);
        let duplicate = format!("{}; {}", v.cookie, v.cookie);
        assert_eq!(v.request(path, &duplicate, tag, None).status, 403);
        let next = v.request(path, &v.cookie, tag, None);
        assert_eq!(next.status, 304);
        assert_eq!(next.body, "");
    }
    assert_eq!(v.get("/api/findings?page=-5").status, 400);
    assert_eq!(v.get("/api/run?run=..%2Fother").status, 404);
    assert_eq!(
        v.get("/api/runs").json(),
        json!({"count":2,"locked":true,"runs":[]})
    );
    assert_eq!(v.get("/api/run?run=other").status, 401);
    fs::write(
        v.dir.join("viewer-auth.json"),
        r#"{"email":"sample@example.invalid","token":"never-expose","verified_at":"2099-01-01"}"#,
    )
    .unwrap();
    assert_eq!(
        v.request("/api/auth/status", "", "none", None).json(),
        json!({"verified":false,"email":null})
    );
    assert_eq!(
        v.get("/api/auth/status").json(),
        json!({"verified":true,"email":"sample@example.invalid"})
    );
    assert_eq!(v.get("/api/runs").json()["locked"], false);
    let other = v.get("/api/run?run=other");
    assert_eq!(other.json()["run_name"], "other");
    assert_eq!(
        v.request("/api/auth/forget", "", "none", Some("{}")).status,
        403
    );
    assert_eq!(v.post("/api/auth/forget", json!({})).status, 200);
    assert_eq!(
        v.request(
            "/api/run?run=other",
            &v.cookie,
            other.field("etag").unwrap(),
            None
        )
        .status,
        401
    );
}

#[test]
fn bounded_input_private_events_and_pipe_shutdown() {
    let mut v = Viewer::start();
    for route in [
        "/api/auth/otp/start",
        "/api/auth/otp/verify",
        "/api/feedback",
    ] {
        assert_eq!(v.request(route, "", "none", Some("{}")).status, 403);
        assert_eq!(v.post(route, json!({})).status, 400);
    }
    assert_eq!(v.post("/api/report/send", json!({})).status, 401);
    assert_eq!(
        v.post("/api/event", json!({"data":"x".repeat(65537)}))
            .status,
        413
    );
    assert_eq!(v.request("/api/event", "", "none", Some("{}")).status, 403);
    assert_eq!(v.post("/api/event", json!({"event":"unknown"})).status, 204);
    assert_eq!(
        v.post(
            "/api/event",
            json!({"event":"email_verified","purpose":"history","email":"private","code":"private"})
        )
        .status,
        204
    );
    // The next launcher message must be the relay settings request below.
    // Viewer interactions and any sensitive fields stay off the launcher pipe.
    v.send(json!("http://invalid.example"));
    let result = v.post(
        "/api/auth/otp/start",
        json!({"email":"sample@example.invalid"}),
    );
    assert_eq!(v.message(), json!({"request":"settings"}));
    assert_eq!(result.status, 502);
    assert_eq!(result.json()["error"], "strict_tls_unavailable");
    drop(v.child.stdin.take());
    assert!(v.child.wait().unwrap().success());
    assert!(TcpStream::connect(&v.address).is_err());
}
