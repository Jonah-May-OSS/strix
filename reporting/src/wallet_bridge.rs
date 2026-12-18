//! One-shot loopback transport. No platform credentials, upstream URLs or
//! outbound HTTP in this process. The host sends the approved bytes once
//! and receives only filtered headers for matching requests.
use crate::Result;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    io::{self, BufRead, Read, Write},
    sync::mpsc,
    time::Duration,
};
use tiny_http::{Header, Method, Request, Response, Server};

type Headers = Vec<(String, String)>;
const MAX_REQUEST: usize = 64 * 1024;
const MAX_RESPONSE: usize = 1024 * 1024;
const ATTEMPTS: usize = 3;
const FRAME_LIMIT: u64 = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    status: u16,
    headers: Headers,
    body: String,
}

fn filter(headers: Headers, outbound: bool) -> Headers {
    let connection: Vec<_> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| v.split(',').map(|s| s.trim().to_ascii_lowercase()))
        .collect();
    headers
        .into_iter()
        .filter(|(name, value)| {
            let k = name.to_ascii_lowercase();
            if name.contains(['\r', '\n', ':'])
                || value.contains(['\r', '\n'])
                || connection.contains(&k)
                || matches!(
                    k.as_str(),
                    "connection"
                        | "keep-alive"
                        | "proxy-authenticate"
                        | "proxy-authorization"
                        | "proxy-connection"
                        | "te"
                        | "trailer"
                        | "transfer-encoding"
                        | "upgrade"
                        | "content-length"
                        | "x-strix-authorization"
                        | "x-strix-workspace"
                )
            {
                return false;
            }
            if outbound {
                !matches!(
                    k.as_str(),
                    "forwarded"
                        | "host"
                        | "true-client-ip"
                        | "x-forwarded-for"
                        | "x-forwarded-host"
                        | "x-forwarded-proto"
                        | "x-real-ip"
                        | "x-vercel-forwarded-for"
                )
            } else {
                !matches!(
                    k.as_str(),
                    "cache-control" | "content-encoding" | "location"
                )
            }
        })
        .collect()
}

fn failure(req: Request, status: u16, message: &str) {
    let _ = req.respond(
        Response::from_string(json!({"error":message}).to_string())
            .with_status_code(status)
            .with_header(Header::from_bytes("Content-Type", "application/json").unwrap())
            .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap()),
    );
}

fn respond(req: Request, reply: Reply) -> Result<()> {
    if (300..400).contains(&reply.status) {
        failure(req, 502, "Strix billing refused an unexpected redirect");
        return Ok(());
    }
    let bytes = STANDARD.decode(reply.body)?;
    if !(200..600).contains(&reply.status) || bytes.len() > MAX_RESPONSE {
        failure(req, 502, "Invalid upstream response");
        return Ok(());
    }
    let mut response = Response::from_data(bytes)
        .with_status_code(reply.status)
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap());
    for (key, value) in filter(reply.headers, false) {
        if let Ok(header) = Header::from_bytes(key, value) {
            response.add_header(header);
        }
    }
    let _ = req.respond(response);
    Ok(())
}

fn line(input: &mut impl BufRead) -> Result<String> {
    let mut text = String::new();
    input.take(FRAME_LIMIT).read_line(&mut text)?;
    if !text.ends_with('\n') {
        return Err("incomplete wallet frame".into());
    }
    Ok(text)
}

pub fn run() -> Result<()> {
    let mut input = io::stdin().lock();
    let expected = STANDARD.decode(line(&mut input)?.trim())?;
    drop(input);
    if expected.len() > MAX_REQUEST {
        return Err("oversized wallet request".into());
    }
    let server = Server::http(("127.0.0.1", 0)).map_err(|_| "wallet loopback unavailable")?;
    let addr = server.server_addr().to_ip().ok_or("no wallet address")?;
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).map_err(|_| "randomness unavailable")?;
    let path = format!("/topup/{}", URL_SAFE_NO_PAD.encode(secret));
    let mut output = io::stdout().lock();
    writeln!(output, "http://{addr}{path}")?;
    output.flush()?;

    // EOF from the parent tears down the listener even while no clients connect.
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut input = io::stdin().lock();
        while let Ok(text) = line(&mut input) {
            if tx.send(text).is_err() {
                break;
            }
        }
    });
    let mut used = 0;
    loop {
        match rx.try_recv() {
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            Ok(_) => return Err("unexpected wallet reply".into()),
        }
        let Some(mut req) = server.recv_timeout(Duration::from_millis(100))? else {
            continue;
        };
        if req.method() != &Method::Post {
            failure(req, 405, "Method not allowed");
            continue;
        }
        if req.url() != path {
            failure(req, 404, "Not found");
            continue;
        }
        if req
            .headers()
            .iter()
            .any(|h| h.field.equiv("Transfer-Encoding"))
        {
            failure(req, 400, "Chunked request bodies are not supported");
            continue;
        }
        let Some(len) = req.body_length() else {
            failure(req, 411, "A valid Content-Length is required");
            continue;
        };
        if len > MAX_REQUEST {
            failure(req, 413, "Request body is too large");
            continue;
        }
        let mut body = vec![0; len];
        if req.as_reader().read_exact(&mut body).is_err() || body != expected {
            failure(req, 403, "Request body did not match the approved top-up");
            continue;
        }
        if used >= ATTEMPTS {
            failure(req, 429, "Wallet request limit reached");
            continue;
        }
        used += 1;
        let headers = req
            .headers()
            .iter()
            .map(|h| (h.field.to_string(), h.value.to_string()))
            .collect();
        serde_json::to_writer(&mut output, &filter(headers, true))?;
        writeln!(output)?;
        output.flush()?;
        let reply = rx.recv()?;
        respond(req, serde_json::from_str(&reply)?)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_filter_preserves_wallet_proof_only() {
        let headers = [
            ("Authorization", "Payment proof"),
            ("Proxy-Authorization", "discard"),
            ("X-Strix-Authorization", "untrusted"),
            ("x-strix-workspace", "other"),
            ("Host", "invalid"),
            ("Connection", "a, B"),
            ("b", "bad"),
            ("A", "bad"),
            ("Content-Length", "1"),
            ("X-Real-IP", "bad"),
        ]
        .map(|(k, v)| (k.into(), v.into()));
        assert_eq!(
            filter(headers.to_vec(), true),
            vec![("Authorization".into(), "Payment proof".into())]
        );
    }
    #[test]
    fn response_filter_strips_redirects_hop_headers_and_line_breaks() {
        let headers = [
            ("Location", "invalid"),
            ("Cache-Control", "public"),
            ("Content-Encoding", "gzip"),
            ("Connection", "custom"),
            ("custom", "no"),
            ("Bad", "a\r\nb"),
            ("Content-Type", "application/json"),
        ]
        .map(|(k, v)| (k.into(), v.into()));
        assert_eq!(
            filter(headers.to_vec(), false),
            vec![("Content-Type".into(), "application/json".into())]
        );
    }
    #[test]
    fn frames_require_a_newline_and_are_bounded() {
        assert!(line(&mut &b"partial"[..]).is_err());
        let data = vec![b'x'; FRAME_LIMIT as usize + 1];
        assert!(line(&mut &data[..]).is_err());
        assert_eq!(line(&mut &b"one\ntwo\n"[..]).unwrap(), "one\n");
    }
}
