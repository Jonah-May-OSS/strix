//! Private application storage for run.json and spreadsheet-safe report rows.
mod comparison;
mod findings;
mod lifecycle;
mod provenance;
mod publication;
mod roster;
mod session;
mod timing;
mod withdrawal;
use crate::{bundle, coverage, export, publish, sarif, Result};
use serde::de::IgnoredAny;
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
};

fn path(input: &str) -> io::Result<PathBuf> {
    let path: PathBuf = serde_json::from_str(input)?;
    if !path.is_absolute() || path.file_name() != Some("run.json".as_ref()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected absolute run.json path",
        ));
    }
    Ok(path)
}

// Validate without materializing a second record or rounding large JSON integers.
fn is_object(text: &str) -> io::Result<bool> {
    serde_json::from_str::<IgnoredAny>(text)?;
    Ok(text.trim_start().starts_with('{'))
}

// Re-indent compact JSON supplied by the app. Copy strings and numeric lexemes
// verbatim, including escape sequences, exponents and integers larger than u64.
fn pretty(input: &str, mut file: impl Write) -> io::Result<()> {
    const CHUNK: usize = 512 * 1024;
    let mut out = Vec::with_capacity(input.len().saturating_mul(2).min(CHUNK));
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escape = false;
    let mut last = 0;
    for &b in input.as_bytes() {
        if out.len() >= CHUNK {
            file.write_all(&out)?;
            out.clear();
        }
        if quoted {
            out.push(b);
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                quoted = false;
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        let closing = matches!(b, b']' | b'}');
        if closing {
            depth -= 1;
        }
        let opening = matches!(last, b'[' | b'{');
        if last == b',' || opening != closing {
            out.push(b'\n');
            out.resize(out.len() + depth * 2, b' ');
        }
        if b == b':' {
            out.extend_from_slice(b": ");
        } else {
            out.push(b);
        }
        if matches!(b, b'[' | b'{') {
            depth += 1;
        }
        quoted = b == b'"';
        last = b;
    }
    file.write_all(&out)
}

pub(super) fn replace(path: &Path, record: &str) -> io::Result<()> {
    if path.file_name() == Some("run.json".as_ref()) {
        return replace_validated(path, &public_record(record)?.text);
    }
    if !is_object(record)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    replace_validated(path, record)
}

fn public_record(record: &str) -> io::Result<roster::Record<'_>> {
    if !record.trim_start().starts_with('{') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected run record",
        ));
    }
    Ok(roster::filter(record.into())?)
}

fn replace_validated(path: &Path, record: &str) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("missing temporary file entropy"))?;
    let temp = parent.join(format!(
        ".strix-record.{:032x}.tmp",
        u128::from_le_bytes(random)
    ));
    let mut file = bundle::output(&temp)?;
    let result = pretty(record, &mut file).and_then(|()| file.flush());
    drop(file);
    if let Err(error) = result.and_then(|()| fs::rename(&temp, path)) {
        let _ = fs::remove_file(temp);
        return Err(error);
    }
    Ok(())
}

fn read(path: &Path) -> io::Result<String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("{}".to_owned()),
        Err(e) => return Err(e),
        Ok(meta) if !meta.is_file() => return Err(io::ErrorKind::InvalidInput.into()),
        _ => {}
    }
    let text = fs::read_to_string(path)?;
    if !text.trim_start().starts_with('{') {
        serde_json::from_str::<IgnoredAny>(&text)?;
        return Ok("null".to_owned());
    }
    // Remove only insignificant whitespace. Canonical usage objects then
    // match the ledger's compact serialization, even after a pretty save.
    let mut text = roster::filter(text.into())?.text.into_owned().into_bytes();
    let mut quoted = false;
    let mut escaped = false;
    text.retain(|&byte| {
        if escaped {
            escaped = false;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if quoted {
            escaped = byte == b'\\';
        } else if byte.is_ascii_whitespace() {
            return false;
        }
        true
    });
    String::from_utf8(text).map_err(|_| io::ErrorKind::InvalidData.into())
}

// JSON fields never contain literal tabs or newlines. Borrow the payload for
// publication and reconstruct the two-line batch without copying the findings.
fn artifact(op: &str, input: &str) -> Result<String> {
    match op {
        "format-coverage" => {
            return Ok(serde_json::to_string(&coverage::document(
                &serde_json::from_str(input)?,
            )?)?)
        }
        "format-sarif" => {
            return Ok(serde_json::to_string(&sarif::build(
                &serde_json::from_str(input)?,
            )?)?)
        }
        _ => {}
    }
    let (name, body) = input.split_once('\t').ok_or("missing artifact")?;
    let dest: PathBuf = serde_json::from_str(name)?;
    let mut out = Vec::new();
    match op {
        "findings" => {
            let (saved, reports) = body.split_once('\t').ok_or("missing findings")?;
            let input = saved.as_bytes().chain(&b"\n"[..]).chain(reports.as_bytes());
            publish::run(op, &dest, input, &mut out)?;
            return Ok(String::from_utf8(out)?);
        }
        "executive" => {
            let text: String = serde_json::from_str(body)?;
            publish::run(op, &dest, text.as_bytes(), &mut out)?;
        }
        "sarif" | "coverage" => publish::run(op, &dest, body.as_bytes(), &mut out)?,
        _ => return Err("unknown publication".into()),
    }
    Ok("null".into())
}

#[cfg(test)]
fn snapshot(file: &Path) -> Result<String> {
    let header = serde_json::json!({"mode":"import","id":"test","offset":0,"subscription":false});
    let reply = session::Session::default().request(&format!(
        "restore\t{}\t{header}",
        serde_json::to_string(file)?
    ))?;
    Ok(reply.rsplit('\t').next().unwrap().to_owned())
}

#[cfg(test)]
fn handle(request: &str) -> io::Result<String> {
    dispatch(request, &mut provenance::Cache::default())
}

fn dispatch(request: &str, cache: &mut provenance::Cache) -> io::Result<String> {
    let invalid = io::ErrorKind::InvalidInput;
    let (op, input) = request.split_once('\t').ok_or(invalid)?;
    match op {
        "read" => read(&path(input)?),
        "timing" => timing::project(input),
        "fail-on" => {
            let (threshold, levels): (Option<String>, Vec<serde_json::Value>) =
                serde_json::from_str(input)?;
            Ok(crate::terminal::fails_build(threshold.as_deref(), &levels)?.to_string())
        }
        "initial-record" => {
            let initial: lifecycle::Initial = serde_json::from_str(input)?;
            initial
                .record()
                .map(|record| record.to_string())
                .map_err(|e| io::Error::other(e.to_string()))
        }
        "report-state" => {
            let change: lifecycle::Change = serde_json::from_str(input)?;
            if matches!(change, lifecycle::Change::Begin) {
                *cache = provenance::Cache::default();
            }
            Ok(serde_json::to_string(&change.patch())?)
        }
        "coverage-summary" => {
            let summary = coverage::summary(&serde_json::from_str(input)?)
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(summary.to_string())
        }
        "report-compare" | "report-decision" => {
            comparison::request(op, input).map_err(|e| io::Error::other(e.to_string()))
        }
        "finding-create" | "finding-revise" | "finding-deletion" => {
            findings::request(op, input).map_err(|e| io::Error::other(e.to_string()))
        }
        "finish-withdrawal" => {
            withdrawal::finish(input).map_err(|e| io::Error::other(e.to_string()))?;
            Ok("null".into())
        }
        "publish-run" => {
            publication::save(input, cache, None).map_err(|e| io::Error::other(e.to_string()))
        }
        "prepare-record" => {
            let (target, rest) = input.split_once('\t').ok_or(invalid)?;
            let (header, options) = rest.split_once('\t').ok_or(invalid)?;
            let record =
                lifecycle::prepare(header, options).map_err(|e| io::Error::other(e.to_string()))?;
            replace(&path(target)?, &record)?;
            Ok("null".to_owned())
        }
        "write" => {
            let (target, record) = input.split_once('\t').ok_or(invalid)?;
            replace(&path(target)?, record)?;
            Ok("null".to_owned())
        }
        "csv" => {
            let fields: [String; 6] = serde_json::from_str(input)?;
            let line = fields.map(|s| export::minimal_csv(&s)).join(",") + "\r\n";
            Ok(serde_json::to_string(&line)?)
        }
        "format-coverage" | "format-sarif" | "executive" | "findings" | "sarif" | "coverage" => {
            artifact(op, input).map_err(|e| io::Error::other(e.to_string()))
        }
        _ => Err(invalid.into()),
    }
}

pub fn stream(reader: impl BufRead, mut writer: impl Write) -> Result<()> {
    let mut worker = session::Session::default();
    for line in reader.lines() {
        match worker.request(&line?) {
            Ok(value) => writeln!(writer, "ok\t{value}")?,
            Err(e) => writeln!(writer, "error\t{}", serde_json::to_string(&e.to_string())?)?,
        }
        writer.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
