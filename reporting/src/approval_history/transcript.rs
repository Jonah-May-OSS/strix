//! The private worker combines the public replay with local history after authorization.
//! No approval records are sent to the standalone reader or to a configured override.
use super::{inspect, open, replay, version};
use crate::Result;
use serde::{de::IgnoredAny, Deserialize};
use std::{
    fs,
    hash::{BuildHasher, RandomState},
    io::Write,
    path::Path,
    sync::LazyLock,
};

static HASHES: LazyLock<RandomState> = LazyLock::new(RandomState::new);

// Validate an override without re-encoding its data or accepting injected overlay fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct External {
    #[serde(rename = "agents")]
    _agents: Vec<IgnoredAny>,
    #[serde(rename = "events")]
    _events: Vec<IgnoredAny>,
}

pub(super) fn render(
    run: &str,
    history: &Path,
    meta: Option<fs::Metadata>,
    previous: Option<&str>,
    external: Option<String>,
) -> Result<Vec<u8>> {
    let root = Path::new(run);
    let has_history = meta.is_some();
    let private = version(run, meta)?;
    let public = match &external {
        Some(bytes) => HASHES.hash_one(bytes),
        None => strix_viewer::transcript_version(root, &HASHES)?,
    };
    let tag = format!(
        "\"{:016x}\"",
        HASHES.hash_one((run, external.is_some(), public, &private))
    );
    let mut frame = Vec::new();
    write!(frame, "{tag}\t")?;
    if previous == Some(tag.as_str()) {
        return Ok(frame);
    }
    if let Some(data) = external {
        let data = data.trim();
        if !data.starts_with('{') || data.contains(['\r', '\n']) {
            return Err("invalid transcript frame".into());
        }
        serde_json::from_str::<External>(data)?;
        frame.extend_from_slice(data.as_bytes());
    } else {
        strix_viewer::replay(root, &mut frame)?;
        if public != strix_viewer::transcript_version(root, &HASHES)? {
            return Err("transcript changed".into());
        }
    }
    if frame.pop() != Some(b'}') {
        return Err("incomplete transcript".into());
    }
    frame.extend_from_slice(br#","approval_history":"#);
    if has_history {
        replay(open(history, false)?, &mut frame)?;
    } else {
        frame.extend_from_slice(b"[]");
    }
    frame.push(b'}');
    if version(run, inspect(history)?)? != private {
        return Err("history changed".into());
    }
    Ok(frame)
}
