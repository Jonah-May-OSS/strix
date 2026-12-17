//! Authenticated saved-run HTTP host. No control callbacks or scan runtime.
use crate::{approval_history, history, relay, viewer_auth, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, Cursor, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use strix_viewer::{PageReader, Query};
use subtle::ConstantTimeEq;
use tiny_http::{Header, Method, Request, Response, Server};

#[derive(Deserialize)]
struct Options {
    args: Vec<String>,
    private_dir: PathBuf,
    transcript: Option<PathBuf>,
    telemetry: bool,
    pqc: String,
}

struct Session {
    options: Options,
    base: PathBuf,
    run: PathBuf,
    cookie: String,
    token: String,
    pages: Mutex<PageReader>,
    settings: Mutex<mpsc::Receiver<String>>,
}

type Reply = Response<Cursor<Vec<u8>>>;

fn emit(value: Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{value}")?;
    out.flush()
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name, value).expect("static or generated header")
}
fn response(status: u16, mime: &str, data: impl Into<Vec<u8>>) -> Reply {
    Response::from_data(data)
        .with_status_code(status)
        .with_header(header("Content-Type", mime))
        .with_header(header("Cache-Control", "private, no-store"))
        .with_header(header(
            "Content-Security-Policy",
            "frame-ancestors 'none'; base-uri 'none'",
        ))
        .with_header(header("X-Frame-Options", "DENY"))
        .with_header(header("Referrer-Policy", "no-referrer"))
        .with_header(header("X-Content-Type-Options", "nosniff"))
}
fn data(value: Value) -> Reply {
    response(200, "application/json", value.to_string())
}
fn error(status: u16, msg: &str) -> Reply {
    response(status, "application/json", json!({"error":msg}).to_string())
}
fn field<'a>(request: &'a Request, name: &'static str) -> Option<&'a str> {
    request
        .headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str())
}
fn param(query: &str, name: &str) -> Option<String> {
    form_urlencoded::parse(query.as_bytes())
        .find(|(k, v)| k == name && !v.is_empty())
        .map(|(_, v)| v.into_owned())
}

fn external(binary: &Path, root: &Path) -> Result<String> {
    if !binary.is_absolute() || !binary.is_file() {
        return Err("missing reader".into());
    }
    // The host has already stripped credentials from this process's environment.
    let mut child = Command::new(binary)
        .arg(root)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut pipe = child.stdout.take().ok_or("missing pipe")?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut body = String::new();
        let _ = tx.send(pipe.read_to_string(&mut body).map(|_| body));
    });
    let start = Instant::now();
    while child.try_wait()?.is_none() {
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            child.wait()?;
            return Err("reader timed out".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
    if !child.wait()?.success() {
        return Err("reader failed".into());
    }
    Ok(rx.recv_timeout(Duration::from_secs(1))??)
}

impl Session {
    fn matches(&self, s: &str) -> bool {
        bool::from(self.token.as_bytes().ct_eq(s.as_bytes()))
    }
    fn authorized(&self, r: &Request) -> bool {
        field(r, "Cookie")
            .unwrap_or_default()
            .split(';')
            .filter_map(|part| part.trim().split_once('='))
            .any(|(key, value)| key == self.cookie && self.matches(value))
    }
    fn auth_path(&self) -> PathBuf {
        self.options.private_dir.join("viewer-auth.json")
    }
    fn verified(&self) -> bool {
        viewer_auth::status(self.auth_path())["verified"] == true
    }

    fn directory(&self, name: Option<&str>) -> Option<PathBuf> {
        let Some(name) = name.filter(|s| !s.is_empty()) else {
            return Some(self.run.clone());
        };
        if Path::new(name).file_name() != Some(name.as_ref()) {
            return None;
        }
        let candidate = self.base.join(name);
        if !candidate.symlink_metadata().ok()?.is_dir()
            || !candidate
                .join("run.json")
                .symlink_metadata()
                .ok()?
                .is_file()
        {
            return None;
        }
        Some(candidate)
    }
    fn read(&self, q: Query) -> Result<Reply> {
        let mut frame = Vec::new();
        if q.kind.as_deref() == Some("transcript") {
            let custom = self
                .options
                .transcript
                .as_ref()
                .map(|p| external(p, &q.root))
                .transpose()?;
            frame = approval_history::snapshot(
                self.options.private_dir.join("approval-history"),
                &q.root,
                q.previous,
                custom,
            )?;
        } else {
            self.pages.lock().map_err(|_| "page lock")?.request(
                q,
                &mut frame,
                history::viewer_history,
            )?;
            frame.pop();
        }
        let i = frame
            .iter()
            .position(|b| *b == b'\t')
            .ok_or("missing validator")?;
        let etag = header("ETag", std::str::from_utf8(&frame[..i])?);
        frame.drain(..=i);
        Ok(response(
            if frame.is_empty() { 304 } else { 200 },
            "application/json",
            frame,
        )
        .with_header(etag))
    }
    fn get(&self, r: &Request, path: &str, query: &str) -> Reply {
        if !path.starts_with("/api/") {
            let Some((mime, bytes)) = strix_viewer::session_asset(path) else {
                return error(404, "not found");
            };
            let mut reply = response(200, mime, bytes);
            if mime.starts_with("text/html")
                && param(query, "token").is_some_and(|t| self.matches(&t))
            {
                reply.add_header(header(
                    "Set-Cookie",
                    &format!(
                        "{}={}; Path=/; HttpOnly; SameSite=Strict",
                        self.cookie, self.token
                    ),
                ));
            }
            return reply;
        }
        let session = self.authorized(r);
        let mut q = Query {
            root: self.base.clone(),
            page: None,
            selected: None,
            kind: None,
            conditional: true,
            previous: field(r, "If-None-Match").map(String::from),
        };
        let kind = match path {
            "/api/capabilities" => return data(json!({"can_steer":false})),
            "/api/auth/status" => {
                return data(if session {
                    viewer_auth::status(self.auth_path())
                } else {
                    json!({"verified":false,"email":null})
                })
            }
            "/api/runs" => {
                if session && self.verified() {
                    "history"
                } else {
                    "locked"
                }
            }
            _ if !session => return error(403, "forbidden"),
            _ => {
                let Some(root) = self.directory(param(query, "run").as_deref()) else {
                    return error(404, "unknown run");
                };
                if root != self.run && !self.verified() {
                    return error(401, "unverified");
                }
                q.root = root;
                match path {
                    "/api/approvals" => return data(json!({"pending":[],"can_decide":false})),
                    "/api/run" if param(query, "viewer").as_deref() == Some("1") => "viewer",
                    "/api/findings" => {
                        let page = param(query, "page").unwrap_or_else(|| "1".to_owned());
                        if page.len() > 9 || !page.bytes().all(|b| b.is_ascii_digit()) {
                            return error(400, "invalid page");
                        }
                        q.page = page.parse().ok();
                        q.selected = param(query, "selected");
                        "findings"
                    }
                    "/api/run" | "/api/transcript" | "/api/vulnerabilities" | "/api/report" => {
                        &path[5..]
                    }
                    _ => return error(404, "unknown endpoint"),
                }
            }
        };
        q.kind = Some(kind.to_owned());
        self.read(q).unwrap_or_else(|_| {
            error(
                503,
                match kind {
                    "transcript" => "transcript unavailable",
                    "findings" => "findings unavailable",
                    _ => "report unavailable",
                },
            )
        })
    }

    fn relay(&self, send: impl FnOnce(String, bool) -> Value) -> Reply {
        let mode = self.options.pqc.as_str();
        let Ok(settings) = self.settings.lock() else {
            return error(502, "unavailable");
        };
        if emit(json!({"request":"settings"})).is_err() {
            return error(502, "unavailable");
        }
        let Ok(url) = settings.recv_timeout(Duration::from_secs(30)) else {
            return error(502, "unavailable");
        };
        drop(settings);
        if !matches!(mode, "0" | "1") || !url.starts_with("https://") {
            return error(
                502,
                if mode == "0" {
                    "unavailable"
                } else {
                    "strict_tls_unavailable"
                },
            );
        }
        let result = send(url, mode == "1");
        if let Some(code) = result["error"].as_str() {
            return error(
                match code {
                    "run_not_finished" => 409,
                    "rate_limited" => 429,
                    "invalid_email" | "invalid_message" | "work_email_required" => 400,
                    "invalid_code" | "forbidden" => 403,
                    "reverify" => 401,
                    "too_large" => 413,
                    "pdf_generation_failed" => 503,
                    _ => 502,
                },
                code,
            );
        }
        data(result)
    }
    fn post(&self, r: &mut Request, path: &str) -> Reply {
        if !self.authorized(r) {
            return error(403, "forbidden");
        }
        let mut bytes = Vec::new();
        if r.as_reader().take(65537).read_to_end(&mut bytes).is_err() || bytes.len() > 65536 {
            return error(413, "too_large");
        }
        let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        let text = |name: &str| body[name].as_str().unwrap_or_default().trim().to_owned();
        match path {
            "/api/event" => {
                if self.options.telemetry {
                    let event = text("event");
                    let msg = match event.as_str() {
                        "cta_clicked" => {
                            Some(json!({"event":event,"cta":text("cta"),"surface":text("surface")}))
                        }
                        "email_submitted"
                        | "email_verified"
                        | "report_sent"
                        | "work_email_required" => {
                            Some(json!({"event":event,"purpose":text("purpose")}))
                        }
                        _ => None,
                    };
                    if let Some(value) = msg {
                        let _ = emit(value);
                    }
                }
                response(204, "text/plain", Vec::new())
            }
            "/api/auth/forget" => viewer_auth::forget(self.auth_path())
                .map(data)
                .unwrap_or_else(|_| error(502, "unavailable")),
            "/api/report/send" => {
                if !self.verified() {
                    return error(401, "unverified");
                }
                let Some(root) = self.directory(Some(&text("run"))) else {
                    return error(404, "unknown run");
                };
                self.relay(|url, strict| {
                    let mut result = relay::send_report(&root, url, strict, self.auth_path());
                    if result["error"].is_null() {
                        result["ok"] = json!(true)
                    }
                    result
                })
            }
            "/api/auth/otp/start" | "/api/auth/otp/verify" | "/api/feedback" => {
                let email = text("email");
                let code = text("code");
                let message = text("message");
                let action = match path {
                    "/api/auth/otp/verify" if email.is_empty() || code.is_empty() => {
                        return error(400, "invalid_code")
                    }
                    _ if email.is_empty() => return error(400, "invalid_email"),
                    "/api/auth/otp/verify" => relay::Action::Verify {
                        email,
                        code,
                        auth_path: self.auth_path(),
                    },
                    "/api/feedback" if message.is_empty() => return error(400, "invalid_message"),
                    "/api/feedback" => relay::Action::Feedback {
                        email,
                        message: message.chars().take(5000).collect(),
                    },
                    _ => relay::Action::Start { email },
                };
                self.relay(|url, strict| {
                    let result = relay::contact(url, strict, action);
                    if result["ok"] == true {
                        if path == "/api/feedback" && self.options.telemetry {
                            let _ = emit(json!({"event":"feedback_submitted"}));
                        }
                        if path == "/api/auth/otp/verify" {
                            return json!({"verified":true,"email":result["email"]});
                        }
                    }
                    result
                })
            }
            _ => error(404, "unknown endpoint"),
        }
    }
    fn handle(&self, mut r: Request) {
        let url = r.url().to_owned();
        let (path, query) = url.split_once('?').unwrap_or((&url, ""));
        let reply = match r.method() {
            Method::Get => self.get(&r, path, query),
            Method::Post => self.post(&mut r, path),
            _ => error(405, "method not allowed"),
        };
        let _ = r.respond(reply);
    }
}

pub fn run() -> Result<()> {
    let mut lines = io::stdin().lock().lines();
    let options: Options = serde_json::from_str(&lines.next().ok_or("missing viewer options")??)?;
    let base = std::env::current_dir()?.join("strix_runs");
    let mut plan = super::launch(&base, &options.args)?;
    let Some(name) = plan["run"].as_str() else {
        return Ok(emit(plan)?);
    };
    let run = base.join(name);
    let host = plan["host"].as_str().ok_or("invalid host")?;
    let port = plan["port"].as_u64().ok_or("invalid port")? as u16;
    let server = Arc::new(
        Server::http((host, port))
            .or_else(|err| {
                if port == 0 {
                    Err(err)
                } else {
                    Server::http((host, 0))
                }
            })
            .map_err(|_| "cannot bind viewer")?,
    );
    let bound = server.server_addr().to_ip().ok_or("missing address")?;
    let mut key = [0; 32];
    getrandom::fill(&mut key).map_err(|_| "no random source")?;
    let token = URL_SAFE_NO_PAD.encode(key);
    let address = if bound.ip().is_unspecified() {
        format!("127.0.0.1:{}", bound.port())
    } else {
        bound.to_string()
    };
    plan["url"] = json!(format!("http://{address}/?token={token}"));
    let (tx, rx) = mpsc::channel();
    let state = Arc::new(Session {
        base,
        run,
        options,
        cookie: format!("strix_viewer_session_{}", bound.port()),
        token,
        pages: Mutex::default(),
        settings: Mutex::new(rx),
    });
    emit(plan)?;
    for _ in 0..4 {
        let state = state.clone();
        let server = server.clone();
        thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                while let Ok(req) = server.recv() {
                    state.handle(req)
                }
            })?;
    }
    // EOF is the lifetime boundary. Do not block shutdown on idle HTTP connections.
    for line in lines {
        tx.send(serde_json::from_str::<String>(&line?)?)?;
    }
    Ok(())
}
