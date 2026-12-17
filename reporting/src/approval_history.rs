//! Session-private replay log. Only the session host may request the combined transcript.
use crate::Result;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Deserialize)]
struct Request {
    root: PathBuf,
    // The host resolves this path even when the run no longer exists. Hash the
    // exact spelling used by Python, including Windows drive and UNC prefixes.
    run: String,
    #[serde(flatten)]
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Action {
    Append {
        agent_id: String,
        content: String,
        summary: Option<String>,
    },
    Snapshot {
        previous: Option<String>,
        external: Option<String>,
    },
    Read,
}

fn location(root: &Path, run: &str) -> Result<PathBuf> {
    if !root.is_absolute() || !Path::new(run).is_absolute() {
        return Err("absolute paths required".into());
    }
    let digest = format!("{:x}", Sha256::digest(run.as_bytes()));
    Ok(root.join(format!("{}.jsonl", &digest[..32])))
}

fn inspect(path: &Path) -> Result<Option<fs::Metadata>> {
    let parent = path.parent().ok_or("missing parent")?;
    match parent.symlink_metadata() {
        Ok(meta) if meta.is_dir() => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        _ => return Err("unsafe history directory".into()),
    }
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err("unsafe history file".into()),
    }
}

fn open(path: &Path, append: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(!append).append(append).create(append);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err("unsafe history file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
            return Err("history file must be private".into());
        }
    }
    Ok(file)
}

fn replay(file: File, out: &mut Vec<u8>) -> Result<()> {
    out.push(b'[');
    let start = out.len();
    for line in BufReader::new(file).split(b'\n') {
        let Ok(Value::Object(mut row)) = serde_json::from_slice(&line?) else {
            continue;
        };
        if !["agent_id", "content", "timestamp"]
            .iter()
            .all(|k| row.get(*k).is_some_and(Value::is_string))
        {
            continue;
        }
        row.retain(|key, val| {
            matches!(
                key.as_str(),
                "agent_id" | "content" | "timestamp" | "summary"
            ) && val.is_string()
        });
        if out.len() > start {
            out.push(b',');
        }
        serde_json::to_writer(&mut *out, &row)?;
    }
    out.push(b']');
    Ok(())
}

fn version(run: &str, meta: Option<fs::Metadata>) -> Result<Vec<u8>> {
    let Some(meta) = meta else {
        return Ok(b"none".to_vec());
    };
    let mut hash = Sha256::new();
    hash.update(run.as_bytes());
    hash.update(meta.len().to_le_bytes());
    hash.update(format!("{:?}", meta.modified()?));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for v in [
            meta.dev(),
            meta.ino(),
            meta.ctime() as u64,
            meta.ctime_nsec() as u64,
        ] {
            hash.update(v.to_le_bytes());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        hash.update(meta.creation_time().to_le_bytes());
    }
    Ok(format!("{:x}", hash.finalize()).into_bytes())
}

mod transcript;

pub(super) fn snapshot(
    root: PathBuf,
    path: &Path,
    previous: Option<String>,
    external: Option<String>,
) -> Result<Vec<u8>> {
    let resolved = path.canonicalize()?;
    let run = resolved.to_str().ok_or("invalid path")?;
    #[cfg(windows)]
    let run = run
        .strip_prefix(r"\\?\UNC\")
        .map(|tail| format!(r"\\{tail}"))
        .unwrap_or_else(|| run.trim_start_matches(r"\\?\").to_owned());
    handle(Request {
        root,
        run: run.to_owned(),
        action: Action::Snapshot { previous, external },
    })
}

fn handle(req: Request) -> Result<Vec<u8>> {
    let path = location(&req.root, &req.run)?;
    let meta = inspect(&path)?;
    match req.action {
        Action::Snapshot { previous, external } => {
            transcript::render(&req.run, &path, meta, previous.as_deref(), external)
        }
        Action::Read if meta.is_none() => Ok(b"[]".to_vec()),
        Action::Read => {
            let mut out = Vec::new();
            replay(open(&path, false)?, &mut out)?;
            Ok(out)
        }
        Action::Append {
            agent_id,
            content,
            summary,
        } => {
            let mut dir = fs::DirBuilder::new();
            dir.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                dir.mode(0o700);
            }
            dir.create(&req.root)?;
            let mut record = json!({"agent_id":agent_id,"content":content,"timestamp":OffsetDateTime::now_utc().format(&Rfc3339)?});
            if let Some(text) = summary {
                record["summary"] = Value::String(text);
            }
            let mut bytes = serde_json::to_vec(&record)?;
            bytes.push(b'\n');
            open(&path, true)?.write_all(&bytes)?;
            Ok(b"ok".to_vec())
        }
    }
}

pub fn stream(reader: impl BufRead, mut out: impl Write) -> Result<()> {
    for line in reader.lines() {
        let line = line?;
        // Never include log contents or filesystem details in errors.
        match serde_json::from_str(&line)
            .map_err(Into::into)
            .and_then(handle)
        {
            Ok(data) => out.write_all(&data)?,
            Err(_) => out.write_all(b"error")?,
        }
        out.write_all(b"\n")?;
        out.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
