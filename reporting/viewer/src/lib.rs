//! Loopback-only viewer for a single saved run. No runtime or network clients.
mod browser;
pub mod roster;
pub use browser::BrowserQuery;
mod embedded;
mod findings;
pub use embedded::run_directory;
use findings::Index;
use include_dir::{include_dir, Dir};
use serde_json::{json, Value};
use std::{
    fs,
    hash::{BuildHasher, RandomState},
    io::{self, Cursor, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::SystemTime,
};
pub use strix_transcript::{replay, terminal_history};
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
    small_digest: Option<u64>,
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
        // Some filesystems coalesce equal-length writes into one timestamp.
        // Distinguish small snapshots without rereading large findings arrays.
        small_digest: if meta.len() <= 65536
            && path
                .file_name()
                .is_some_and(|n| n == FINDINGS || n == RUN || n == REPORT || n == "agents.json")
        {
            use std::hash::{DefaultHasher, Hasher};
            use std::io::Read;
            let mut hash = DefaultHasher::new();
            let mut bytes = Vec::with_capacity(meta.len() as usize);
            fs::File::open(path)?.take(65537).read_to_end(&mut bytes)?;
            hash.write(&bytes);
            Some(hash.finish())
        } else {
            None
        },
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

/// Check the same file set for the private viewer and the public replay reader.
pub fn transcript_version(root: &Path, hashes: &RandomState) -> Result<u64> {
    let root = root.canonicalize()?;
    Ok(hashes.hash_one((&root, snapshot(&root, TRANSCRIPT)?)))
}

fn read(root: &Path, name: &str) -> Result<String> {
    match fs::read_to_string(root.join(name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => Ok(other?),
    }
}

/// A saved report is complete only with a terminal status and an end time.
pub fn finished(record: &Value) -> bool {
    matches!(
        record["status"].as_str(),
        Some("completed" | "stopped" | "failed" | "interrupted")
    ) && record["end_time"].as_str().is_some_and(|s| !s.is_empty())
}

fn summary_with_graph(root: &Path, include_graph: bool) -> Result<Value> {
    let record = read(root, RUN)?;
    let mut run: Value = if record.is_empty() {
        json!({"run_name":root.file_name().and_then(|s|s.to_str())})
    } else {
        serde_json::from_str(&record)?
    };
    if !run.is_object() {
        return Err("invalid run metadata".into());
    }
    roster::sanitize(&mut run);
    let graph = if include_graph {
        read(root, GRAPH)?
    } else {
        String::new()
    };
    let count = if graph.is_empty() {
        0
    } else {
        serde_json::from_str::<Value>(&graph)?["statuses"]
            .as_object()
            .map_or(0, |v| v.len())
    };
    run["finished"] = json!((include_graph && record.is_empty()) || finished(&run));
    if include_graph {
        run["viewer_agent_count"] = json!(count);
    }
    Ok(run)
}

fn document(root: &Path, kind: &str, missing: bool) -> Result<Value> {
    let data = match kind {
        "report" => json!({"markdown":read(root,REPORT)?}),
        "runtime" => {
            let record: Value = serde_json::from_str(&read(root, RUN)?)?;
            json!({"running":record["status"]=="running"})
        }
        _ if missing => json!({"finished":false}),
        _ => summary_with_graph(root, kind == "viewer")?,
    };
    Ok(data)
}

fn state_name(data: &Value) -> &'static str {
    match (data["finished"].as_bool(), data["status"].as_str()) {
        (Some(true), Some("failed")) => "failed",
        (Some(true), Some("stopped")) => "stopped",
        (Some(true), Some("interrupted")) => "interrupted",
        (Some(true), Some("completed")) => "finished",
        _ => "live",
    }
}

fn state_label(data: &Value) -> String {
    let name = state_name(data);
    let color = match name {
        "failed" => "#ef4444",
        "finished" => "#22c55e",
        _ => "#eab308",
    };
    format!("[{color}]{name}[/]")
}

/// Resolve the launch banner without sending the full record to the CLI.
pub fn display_state(root: &Path) -> Result<(bool, &'static str)> {
    let before = snapshot(root, &[RUN])?;
    if before[0].is_none() {
        return Err("missing run record".into());
    }
    let data = summary_with_graph(root, false)?;
    if snapshot(root, &[RUN])? != before {
        return Err("report changed".into());
    }
    Ok((data["finished"] == true, state_name(&data)))
}

/// Return only the requested saved artifact. Session checks belong to the caller.
pub fn saved(root: &Path, kind: &str, mut out: impl Write) -> Result<()> {
    let root = root.canonicalize()?;
    let names: &[&str] = match kind {
        "run" | "display" => &[RUN],
        "viewer" => &[RUN, GRAPH],
        "report" => &[REPORT],
        "vulnerabilities" => &[FINDINGS],
        _ => return Err("unknown report artifact".into()),
    };
    let before = snapshot(&root, names)?;
    if kind == "vulnerabilities" {
        let text = read(&root, FINDINGS)?;
        let rows = if before[0].is_none() {
            "[]"
        } else {
            text.trim_start_matches('\u{feff}')
        };
        // Validate the entire array before returning the original UTF-8 bytes.
        serde_json::from_str::<Vec<serde::de::IgnoredAny>>(rows)?;
        if snapshot(&root, names)? != before {
            return Err("report changed".into());
        }
        out.write_all(rows.as_bytes())?;
    } else {
        let mut data = document(&root, kind, before[0].is_none())?;
        if snapshot(&root, names)? != before {
            return Err("report changed".into());
        }
        if kind == "display" {
            let label = state_label(&data);
            data["state_label"] = json!(label);
        }
        serde_json::to_writer(&mut out, &data)?;
    }
    out.flush()?;
    Ok(())
}

/// Both viewers keep at most one index. Match the path as well as the
/// metadata because the authenticated viewer can switch between saved runs.
#[derive(Default)]
struct PageCache(Option<(PathBuf, Option<Stamp>, Index)>);

impl PageCache {
    fn read(
        &mut self,
        path: &Path,
        version: &Option<Stamp>,
        page: usize,
        selected: Option<&str>,
    ) -> Result<Value> {
        if self
            .0
            .as_ref()
            .is_none_or(|(file, known, _)| file != path || known != version)
        {
            let index = Index::open(path)?;
            if stamp(path)? != *version {
                return Err("findings changed".into());
            }
            self.0 = Some((path.to_owned(), version.clone(), index));
        }
        let index = &self.0.as_ref().ok_or("missing index")?.2;
        index.page(path, page, selected)
    }
}

/// One private pipe per viewer. Keep a single index and discard it on file replacement.
pub fn pages(
    input: impl io::BufRead,
    mut out: impl Write,
    history: impl Fn(&Path, bool) -> Result<Value>,
) -> Result<()> {
    let mut reader = PageReader::default();
    for request in input.lines() {
        let line = request?;
        if let Some(input) = line.strip_prefix("browser\t") {
            let request: BrowserQuery = serde_json::from_str(input)?;
            match request.resolve() {
                Ok(q) => reader.request(q, &mut out, &history)?,
                Err(status) => {
                    writeln!(out, "error\t{status}")?;
                    out.flush()?;
                }
            }
        } else if let Some(path) = line.strip_prefix("asset\t") {
            embedded::asset_frame(&serde_json::from_str::<String>(path)?, &mut out)?;
        } else if let Some(args) = line.strip_prefix("directory\t") {
            let (base, name): (PathBuf, String) = serde_json::from_str(args)?;
            serde_json::to_writer(&mut out, &run_directory(&base, &name))?;
            writeln!(out)?;
            out.flush()?;
        } else {
            reader.request(serde_json::from_str(&line)?, &mut out, &history)?;
        }
    }
    Ok(())
}

#[derive(Default)]
pub struct PageReader {
    hashes: RandomState,
    cached: PageCache,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub root: PathBuf,
    pub page: Option<usize>,
    pub selected: Option<String>,
    pub kind: Option<String>,
    #[serde(default)]
    pub conditional: bool,
    pub previous: Option<String>,
}

impl PageReader {
    pub fn request(
        &mut self,
        q: Query,
        mut out: impl Write,
        history: impl Fn(&Path, bool) -> Result<Value>,
    ) -> Result<()> {
        let Self { hashes, cached } = self;
        let kind = q.kind.as_deref().unwrap_or("findings");
        // A snapshot never accepts a filename. Keep the old page-only request
        // shape so an older viewer can still read pages from a newer binary.
        if q.page.is_none() && matches!(kind, "history" | "locked") {
            let result = history(&q.root, kind == "locked")?;
            let body = serde_json::to_vec(&result)?;
            let tag = format!("\"{:016x}\"", hashes.hash_one((&q.root, kind, &body)));
            if q.conditional {
                write!(out, "{tag}\t")?;
            }
            if !q.conditional || q.previous.as_deref() != Some(&tag) {
                out.write_all(&body)?;
            }
            writeln!(out)?;
            out.flush()?;
            return Ok(());
        }
        let names: &[&str] = match (kind, q.page) {
            ("findings", Some(_)) => &[FINDINGS],
            ("run" | "runtime", None) => &[RUN],
            ("viewer", None) => &[RUN, GRAPH],
            ("report", None) => &[REPORT],
            ("transcript", None) => TRANSCRIPT,
            ("vulnerabilities", None) => &[FINDINGS],
            _ => return Err("unsupported viewer request".into()),
        };
        let root = q.root.canonicalize()?;
        let before = snapshot(&root, names)?;
        let tag = format!(
            "\"{:016x}\"",
            hashes.hash_one((&root, kind, &before, q.page, &q.selected))
        );
        if q.conditional && q.previous.as_deref() == Some(&tag) {
            writeln!(out, "{tag}\t")?;
            out.flush()?;
            return Ok(());
        }
        let mut body = Vec::new();
        match (kind, q.page) {
            (_, Some(page)) => {
                let result = cached.read(
                    &root.join(FINDINGS),
                    &before[0],
                    page,
                    q.selected.as_deref(),
                )?;
                serde_json::to_writer(&mut body, &result)?;
            }
            ("transcript", None) => replay(&root, &mut body)?,
            ("vulnerabilities", None) => {
                // Preserve number spelling and whitespace inside strings. JSON
                // allows literal line breaks only outside strings after validation.
                saved(&root, kind, &mut body)?;
                body.retain(|ch| !matches!(ch, b'\r' | b'\n'));
                let start = body
                    .iter()
                    .position(|ch| !ch.is_ascii_whitespace())
                    .unwrap_or(0);
                let end = body
                    .iter()
                    .rposition(|ch| !ch.is_ascii_whitespace())
                    .map_or(0, |i| i + 1);
                body.truncate(end);
                body.drain(..start);
            }
            _ => serde_json::to_writer(&mut body, &document(&root, kind, before[0].is_none())?)?,
        }
        if snapshot(&root, names)? != before {
            return Err("report changed".into());
        }
        if q.conditional {
            write!(out, "{tag}\t")?;
        }
        out.write_all(&body)?;
        out.write_all(b"\n")?;
        out.flush()?;
        Ok(())
    }
}

pub fn session_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    let name = path.trim_start_matches('/');
    let file = UI.get_file(name).unwrap_or(UI.get_file("index.html")?);
    let mime = match file.path().extension()?.to_str()? {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript",
        "css" => "text/css",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    };
    Some((mime, file.contents()))
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name, value).expect("static header or hex validator")
}
const CSP: &str = concat!(
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; ",
    "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; ",
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
);

/// Shared by the saved-run server and the embedded application.
/// The offline evidence viewer additionally restricts resource origins.
pub const SESSION_HEADERS: [(&str, &str); 5] = [
    ("Cache-Control", "private, no-store"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    (
        "Content-Security-Policy",
        "frame-ancestors 'none'; base-uri 'none'",
    ),
];

pub fn session_reply(
    status: u16,
    mime: &str,
    body: impl Into<Vec<u8>>,
) -> Response<Cursor<Vec<u8>>> {
    secured(status, mime, body, None)
}

fn secured(status: u16, mime: &str, body: impl Into<Vec<u8>>, csp: Option<&str>) -> Reply {
    let mut response = Response::from_data(body)
        .with_status_code(status)
        .with_header(header("Content-Type", mime));
    for (name, value) in SESSION_HEADERS {
        let value = if name == "Content-Security-Policy" {
            csp.unwrap_or(value)
        } else {
            value
        };
        response.add_header(header(name, value));
    }
    response
}

fn reply(status: u16, mime: &str, body: impl Into<Vec<u8>>) -> Reply {
    secured(status, mime, body, Some(CSP))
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
    index: Mutex<PageCache>,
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
                ("/api/findings", "page") => {
                    let Some(n) = browser::number(&v) else {
                        return Ok(empty(400));
                    };
                    page = n;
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
            "/api/transcript" => replay(&self.root, &mut body)?,
            "/api/report" => {
                serde_json::to_writer(&mut body, &json!({"markdown":read(&self.root,REPORT)?}))?
            }
            "/api/run" => serde_json::to_writer(&mut body, &summary_with_graph(&self.root, true)?)?,
            "/api/findings" => {
                let file = self.root.join(FINDINGS);
                let mut cached = self.index.lock().map_err(|_| "index unavailable")?;
                let result = cached.read(&file, &before[0], page, selected.as_deref())?;
                drop(cached);
                serde_json::to_writer(&mut body, &result)?;
            }
            _ => unreachable!(),
        }
        if before != snapshot(&self.root, names)? {
            return Ok(empty(503));
        }
        Ok(reply(200, "application/json", body).with_header(header("ETag", &tag)))
    }
}

pub fn serve(path: &Path) -> Result<()> {
    let root = path.canonicalize()?;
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
        index: Mutex::new(PageCache::default()),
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

#[cfg(test)]
mod page_tests {
    use super::*;

    fn read(cache: &mut PageCache, path: &Path, page: usize, id: Option<&str>) -> Result<Value> {
        cache.read(path, &stamp(path)?, page, id)
    }

    fn conditional(
        reader: &mut PageReader,
        root: &Path,
        mut args: Value,
        previous: &str,
    ) -> Result<(String, Value)> {
        args["root"] = json!(root);
        args["conditional"] = json!(true);
        args["previous"] = json!(previous);
        let mut out = Vec::new();
        reader.request(
            serde_json::from_value(args)?,
            &mut out,
            |_, _| unreachable!(),
        )?;
        let frame = std::str::from_utf8(&out)?.strip_suffix('\n').unwrap();
        let (tag, body) = frame.split_once('\t').unwrap();
        assert_eq!(body.is_empty(), tag == previous);
        Ok((
            tag.to_owned(),
            if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(body)?
            },
        ))
    }

    #[test]
    fn validators_track_page_selection_replacement_and_deletion() -> Result<()> {
        let root = std::env::temp_dir().join(format!("page-validators-{}", std::process::id()));
        fs::create_dir(&root)?;
        let path = root.join(FINDINGS);
        let mut reader = PageReader::default();
        let mut page = |number: usize, id: &str, prev: &str| {
            conditional(
                &mut reader,
                &root,
                json!({"page":number,"selected":id}),
                prev,
            )
        };
        fs::write(&path, "invalid")?;
        assert!(page(1, "a", "").is_err());
        let replace = |title: &str| -> Result<()> {
            let tmp = root.join("new.json");
            fs::write(
                &tmp,
                serde_json::to_vec_pretty(
                    &json!([{"id":"a","title":title},{"id":"b","title":"second"}]),
                )?,
            )?;
            fs::rename(tmp, &path)?;
            Ok(())
        };
        replace("before")?;
        let (tag, first) = page(1, "a", "")?;
        assert_eq!(first["detail"]["title"], "before");
        assert_eq!(page(1, "a", &tag)?, (tag.clone(), Value::Null));
        assert_eq!(page(1, "b", &tag)?.1["detail"]["id"], "b");
        assert_ne!(page(2, "a", &tag)?.0, tag);
        replace("change")?;
        let (changed, body) = page(1, "a", &tag)?;
        assert_eq!(body["detail"]["title"], "change");
        fs::remove_file(path)?;
        assert_eq!(page(1, "a", &changed)?.1["total"], 0);
        fs::remove_dir(root)?;
        Ok(())
    }

    #[test]
    fn snapshot_validators_track_only_their_inputs_and_recover_from_bad_json() -> Result<()> {
        let root = std::env::temp_dir().join(format!("snapshot-validators-{}", std::process::id()));
        fs::create_dir(&root)?;
        fs::create_dir(root.join(".state"))?;
        let mut reader = PageReader::default();
        let mut get =
            |kind: &str, prev: &str| conditional(&mut reader, &root, json!({"kind":kind}), prev);
        fs::write(
            root.join(RUN),
            r#"{"status":"completed","end_time":"today"}"#,
        )?;
        fs::write(root.join(GRAPH), r#"{"statuses":{}}"#)?;
        let (base, _) = get("run", "")?;
        let (viewer, body) = get("viewer", &base)?;
        assert_eq!(body["viewer_agent_count"], 0);
        fs::write(root.join(GRAPH), r#"{"statuses":{"one":"done"}}"#)?;
        assert_eq!(get("run", &base)?, (base.clone(), Value::Null));
        assert_eq!(get("viewer", &viewer)?.1["viewer_agent_count"], 1);
        fs::write(root.join(REPORT), "first")?;
        let (tag, _) = get("report", "")?;
        fs::write(root.join(REPORT), "other")?;
        assert_eq!(get("report", &tag)?.1, json!({"markdown":"other"}));
        fs::write(root.join(RUN), "{")?;
        assert!(get("run", &base).is_err());
        fs::write(root.join(RUN), "{}")?;
        assert_eq!(get("run", &base)?.1, json!({"finished":false}));
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn snapshots_are_scoped_and_match_one_shot_reads() -> Result<()> {
        let root = std::env::temp_dir().join(format!("saved-frames-{}", std::process::id()));
        fs::create_dir(&root)?;
        fs::create_dir(root.join(".state"))?;
        fs::write(root.join(RUN), r#"{"status":"completed","end_time":"now"}"#)?;
        fs::write(root.join(GRAPH), r#"{"statuses":{"a":"done"}}"#)?;
        fs::write(root.join(REPORT), "one\ntwo\tthree")?;
        let mut input = String::new();
        fs::write(
            root.join(FINDINGS),
            "\u{feff} \r\n[\n {\"id\":\"x\\ny\",\"number\":1.00}\n ] \r\n",
        )?;
        for kind in [
            "run",
            "viewer",
            "report",
            "viewer",
            "vulnerabilities",
            "transcript",
        ] {
            input.push_str(&json!({"root":root,"kind":kind,"conditional":true}).to_string());
            input.push('\n');
        }
        let mut output = Vec::new();
        pages(input.as_bytes(), &mut output, |_, _| unreachable!())?;
        let output = String::from_utf8(output)?;
        let frames: Vec<_> = output
            .lines()
            .map(|line| line.split_once('\t').unwrap())
            .collect();
        assert_eq!(frames.len(), 6);
        assert!(frames[4].1.contains("1.00"));
        assert_eq!(serde_json::from_str::<Value>(frames[4].1)?[0]["id"], "x\ny");
        assert!(serde_json::from_str::<Value>(frames[5].1)?["agents"].is_array());
        assert_ne!(frames[0].0, frames[1].0);
        assert_eq!(frames[1], frames[3]);
        for (i, kind) in ["run", "viewer", "report"].iter().enumerate() {
            let mut expected = Vec::new();
            saved(&root, kind, &mut expected)?;
            assert_eq!(frames[i].1.as_bytes(), expected);
        }
        for kind in ["../run.json", "approvals", "unknown", "findings"] {
            let invalid = json!({"root":root,"kind":kind}).to_string();
            assert!(pages(invalid.as_bytes(), Vec::new(), |_, _| unreachable!()).is_err());
        }
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn sorted_pages_keep_evidence_only_in_the_selected_detail() -> Result<()> {
        let path = std::env::temp_dir().join(format!("page-sort-{}.json", std::process::id()));
        let mut rows = vec![json!({"title":"naïve","severity":"info","evidence":"private"})];
        rows.extend(
            (0..50)
                .map(|i| json!({"id":i.to_string(),"severity":" HIGH ","title":format!("例 {i}")})),
        );
        rows.push(json!({"id":"last","severity":"critical","description":"large".repeat(40000)}));
        fs::write(&path, serde_json::to_vec_pretty(&rows)?)?;
        let mut cache = PageCache::default();
        let summary = read(&mut cache, &path, 0, None)?;
        assert_eq!(summary["total"], 52);
        assert_eq!(summary["items"], json!([]));
        assert_eq!(
            summary["counts"],
            json!({"critical":1,"high":50,"medium":0,"low":1})
        );
        let first = read(&mut cache, &path, 1, Some("vuln-1"))?;
        assert_eq!(first["items"][0]["id"], "last");
        assert_eq!(first["items"][49]["title"], "例 48");
        assert!(first["items"][0].get("description").is_none());
        assert_eq!(first["detail"]["evidence"], "private");
        let end = read(&mut cache, &path, 9999, Some("vuln-1"))?;
        assert_eq!(end["page"], 2);
        assert_eq!(end["items"][0]["id"], "49");
        assert_eq!(end["items"][1]["id"], "vuln-1");
        assert!(end["items"][1].get("evidence").is_none());
        assert_eq!(end["detail"]["evidence"], "private");
        fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn recover_after_replacement_invalid_input_and_removal() -> Result<()> {
        let root = std::env::temp_dir().join(format!("page-replace-{}", std::process::id()));
        fs::create_dir(&root)?;
        let path = root.join(FINDINGS);
        let mut cache = PageCache::default();
        for bad in ["", "{}", "[{},]", "[1]", "[{}", "[{}{}]", "[] trailing"] {
            fs::write(&path, bad)?;
            assert!(read(&mut cache, &path, 1, None).is_err(), "{bad:?}");
            fs::write(&path, "[]")?;
            assert_eq!(read(&mut cache, &path, 1, None)?["total"], 0);
        }
        for padding in [0, 131068, 131072, 262144] {
            let text=format!("\u{feff}{} [ {{\"title\":\"🌎 }} 例\",\"id\":\"a\"}},\r\n {{\"id\":\"b\",\"title\":\"two\"}} ] "," ".repeat(padding));
            fs::write(&path, text)?;
            let data = read(&mut cache, &path, 1, Some("b"))?;
            assert_eq!(data["items"][0]["title"], "🌎 } 例");
            assert_eq!(data["detail"]["title"], "two");
        }
        fs::remove_file(&path)?;
        let empty = read(&mut cache, &path, 2, Some("a"))?;
        assert_eq!(empty["page"], 1);
        assert!(empty["detail"].is_null());
        fs::remove_dir(root)?;
        Ok(())
    }
}
