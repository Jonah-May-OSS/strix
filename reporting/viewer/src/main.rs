//! Loopback-only viewer for a single saved run. No runtime or network clients.
mod findings;
use findings::Index;
use include_dir::{include_dir, Dir};
use serde_json::{json, Value};
use std::{
    env, fs,
    hash::{BuildHasher, RandomState},
    io::{self, Cursor, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::SystemTime,
};
use tiny_http::{Header, Method, Request, Response, Server};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Reply = Response<Cursor<Vec<u8>>>;
static UI: Dir = include_dir!("$CARGO_MANIFEST_DIR/../../strix/interface/viewer/static");
const RUN: &str = "run.json";
const GRAPH: &str = ".state/agents.json";
const REPORT: &str = "penetration_test_report.md";
const FINDINGS: &str = "vulnerabilities.json";
const TRANSCRIPT: &[&str] = &[RUN, GRAPH, ".state/agents.db", ".state/agents.db-wal"];

#[derive(Debug, PartialEq, Eq, Hash, Clone)]
struct Stamp {
    len: u64,
    modified: SystemTime,
    created: Option<SystemTime>,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}

fn stamp(path: &Path) -> Result<Option<Stamp>> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let meta = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    if !meta.is_file() {
        return Err("expected a regular file".into());
    }
    Ok(Some(Stamp {
        len: meta.len(),
        modified: meta.modified()?,
        created: meta.created().ok(),
        #[cfg(unix)]
        identity: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
    }))
}

fn snapshot(root: &Path, names: &[&str]) -> Result<Vec<Option<Stamp>>> {
    if names.contains(&GRAPH) {
        let state = root.join(".state");
        match state.symlink_metadata() {
            Ok(meta) if !meta.is_dir() || state.canonicalize()?.parent() != Some(root) => {
                return Err("invalid state directory".into())
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        if names == TRANSCRIPT {
            // SQLite can also consult these sidecars. They do not version the payload.
            stamp(&state.join("agents.db-shm"))?;
            stamp(&state.join("agents.db-journal"))?;
        }
    }
    names.iter().map(|name| stamp(&root.join(name))).collect()
}

fn read(root: &Path, name: &str) -> Result<String> {
    match fs::read_to_string(root.join(name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => Ok(other?),
    }
}

fn summary(root: &Path) -> Result<Value> {
    let record = read(root, RUN)?;
    let mut run: Value = if record.is_empty() {
        json!({"run_name":root.file_name().and_then(|s|s.to_str())})
    } else {
        serde_json::from_str(&record)?
    };
    if !run.is_object() {
        return Err("invalid run metadata".into());
    }
    let graph = read(root, GRAPH)?;
    let count = if graph.is_empty() {
        0
    } else {
        serde_json::from_str::<Value>(&graph)?["statuses"]
            .as_object()
            .map_or(0, |v| v.len())
    };
    let done = record.is_empty()
        || (matches!(
            run["status"].as_str(),
            Some("completed" | "stopped" | "failed" | "interrupted")
        ) && run["end_time"].as_str().is_some_and(|s| !s.is_empty()));
    run["finished"] = json!(done);
    run["viewer_agent_count"] = json!(count);
    Ok(run)
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name, value).expect("static header or hex validator")
}
const CSP: &str = concat!(
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; ",
    "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; ",
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
);

fn reply(status: u16, mime: &str, body: impl Into<Vec<u8>>) -> Reply {
    Response::from_data(body)
        .with_status_code(status)
        .with_header(header("Content-Type", mime))
        .with_header(header("Cache-Control", "private, no-store"))
        .with_header(header("Referrer-Policy", "no-referrer"))
        .with_header(header("X-Content-Type-Options", "nosniff"))
        .with_header(header("Content-Security-Policy", CSP))
}

fn empty(status: u16) -> Reply {
    reply(status, "text/plain", Vec::new())
}
fn asset(path: &str) -> Reply {
    let name = if path == "/" {
        "index.html"
    } else {
        path.strip_prefix('/').unwrap_or("")
    };
    let Some(file) = UI.get_file(name) else {
        return empty(404);
    };
    if name == "index.html" {
        let html = file
            .contents_utf8()
            .unwrap()
            .replacen("<html ", "<html data-offline ", 1);
        return reply(200, "text/html; charset=utf-8", html);
    }
    let mime = match name.rsplit('.').next() {
        Some("js") => "text/javascript",
        Some("css") => "text/css",
        Some("png") => "image/png",
        _ => return empty(404),
    };
    reply(200, mime, file.contents())
}

fn field<'a>(req: &'a Request, name: &'static str) -> Option<&'a str> {
    req.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str())
}

struct Viewer {
    root: PathBuf,
    host: String,
    auth: String,
    hashes: RandomState,
    index: Mutex<Option<(Option<Stamp>, Index)>>,
}

impl Viewer {
    fn handle(&self, req: &Request) -> Result<Reply> {
        if field(req, "Host") != Some(self.host.as_str()) {
            return Ok(empty(403));
        }
        if req.method() != &Method::Get {
            return Ok(empty(405));
        }
        let (path, query) = req.url().split_once('?').unwrap_or((req.url(), ""));
        if !path.starts_with("/api/") {
            return Ok(asset(path));
        }
        if field(req, "Authorization") != Some(self.auth.as_str()) {
            return Ok(empty(403));
        }
        let mut page = 1;
        let mut selected = None;
        for (key, v) in form_urlencoded::parse(query.as_bytes()) {
            match (path, key.as_ref()) {
                ("/api/findings", "page")
                    if v.len() <= 9 && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    page = v.parse()?
                }
                ("/api/findings", "selected") => selected = Some(v.into_owned()),
                ("/api/run", "viewer") if v == "1" => {}
                _ => return Ok(empty(400)),
            }
        }
        let names: &[&str] = match path {
            "/api/run" => &[RUN, GRAPH],
            "/api/findings" => &[FINDINGS],
            "/api/report" => &[REPORT],
            "/api/transcript" => TRANSCRIPT,
            _ => return Ok(empty(404)),
        };
        let before = snapshot(&self.root, names)?;
        let tag = format!("\"{:016x}\"", self.hashes.hash_one((req.url(), &before)));
        if field(req, "If-None-Match") == Some(&tag) {
            return Ok(empty(304).with_header(header("ETag", &tag)));
        }
        let mut body = Vec::new();
        match path {
            "/api/transcript" => strix_transcript::replay(&self.root, &mut body)?,
            "/api/report" => {
                serde_json::to_writer(&mut body, &json!({"markdown":read(&self.root,REPORT)?}))?
            }
            "/api/run" => serde_json::to_writer(&mut body, &summary(&self.root)?)?,
            "/api/findings" => {
                let file = self.root.join(FINDINGS);
                let mut cached = self.index.lock().map_err(|_| "index unavailable")?;
                if cached
                    .as_ref()
                    .is_none_or(|(version, _)| version != &before[0])
                {
                    let index = Index::open(&file)?;
                    if stamp(&file)? != before[0] {
                        return Ok(empty(503));
                    }
                    *cached = Some((before[0].clone(), index));
                }
                let index = &cached.as_ref().ok_or("missing index")?.1;
                serde_json::to_writer(&mut body, &index.page(&file, page, selected.as_deref())?)?;
            }
            _ => unreachable!(),
        }
        if before != snapshot(&self.root, names)? {
            return Ok(empty(503));
        }
        Ok(reply(200, "application/json", body).with_header(header("ETag", &tag)))
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 1 || args[0] == "--help" || args[0] == "-h" {
        println!("Usage: strix-viewer RUN_DIRECTORY\nOpen the private URL printed below in your browser. Press Ctrl+C to stop.");
        if args.len() != 1 {
            return Err("expected one directory".into());
        }
        return Ok(());
    }
    let root = Path::new(&args[0]).canonicalize()?;
    if !root.is_dir()
        || snapshot(&root, &[RUN, FINDINGS, REPORT, GRAPH])?
            .iter()
            .all(Option::is_none)
    {
        return Err("expected a saved run directory".into());
    }
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|_| "session entropy unavailable")?;
    let token: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let server = Server::http("127.0.0.1:0").map_err(|e| e.to_string())?;
    let host = server.server_addr().to_string();
    println!("http://{host}/#token={token}");
    io::stdout().flush()?;
    let viewer = Viewer {
        root,
        host,
        auth: format!("Bearer {token}"),
        hashes: RandomState::new(),
        index: Mutex::new(None),
    };
    // Keep page requests responsive during an expensive transcript replay.
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                for request in server.incoming_requests() {
                    let response = viewer.handle(&request).unwrap_or_else(|_| empty(503));
                    let _ = request.respond(response);
                }
            });
        }
    });
    Ok(())
}
