//! Enumerate only direct run directories, newest first. Never traverse links.
use crate::{rows, Result};
use serde::{
    de::{SeqAccess, Visitor},
    Deserializer,
};
use serde_json::{json, Value};
use std::{
    fmt, fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    time::SystemTime,
};

struct Run {
    modified: SystemTime,
    path: PathBuf,
    name: String,
}

fn runs(base: &Path) -> Result<Vec<Run>> {
    enumerate(base, false)
}

fn enumerate(base: &Path, skip_unreadable: bool) -> Result<Vec<Run>> {
    let mut result = vec![];
    for item in fs::read_dir(base)? {
        let item = item?;
        if !item.file_type()?.is_dir() {
            continue;
        }
        let path = item.path();
        let modified = match regular(&path.join("run.json"))
            .and_then(|meta| Ok(meta.map(|m| m.modified()).transpose()?))
        {
            Ok(Some(time)) => time,
            Ok(None) => continue,
            Err(_) if skip_unreadable => continue,
            Err(error) => return Err(error),
        };
        result.push(Run {
            modified,
            name: item.file_name().to_string_lossy().into_owned(),
            path,
        });
    }
    result.sort_by(|a, b| b.modified.cmp(&a.modified).then(b.name.cmp(&a.name)));
    Ok(result)
}

fn regular(path: &Path) -> Result<Option<fs::Metadata>> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(Some(meta)),
        Ok(_) => Err(format!("expected regular file {}", path.display()).into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn select(name: Option<&String>) -> Result<PathBuf> {
    let base = Path::new("strix_runs");
    if let Some(name) = name {
        let path = Path::new(name);
        if path.is_dir() {
            return Ok(path.to_owned());
        }
        if path.file_name() == Some(path.as_os_str()) && base.join(path).is_dir() {
            return Ok(base.join(path));
        }
        return Err("run directory not found".into());
    }
    Ok(runs(base)?.into_iter().next().ok_or("no saved runs")?.path)
}

struct Findings<'a>(&'a str);
impl<'de> Visitor<'de> for Findings<'_> {
    type Value = (usize, usize, [usize; 4]);
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a findings array")
    }
    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut counts = [0; 4];
        let (mut total, mut matched) = (0, 0);
        while let Some(row) = seq.next_element::<Value>()? {
            if !row.is_object() {
                return Err(serde::de::Error::custom("expected finding object"));
            }
            total += 1;
            counts[rows::bucket(row["severity"].as_str())] += 1;
            if !self.0.is_empty()
                && [
                    "title",
                    "id",
                    "severity",
                    "target",
                    "description",
                    "cve",
                    "cwe",
                ]
                .iter()
                .any(|key| {
                    row[*key]
                        .as_str()
                        .is_some_and(|v| v.to_lowercase().contains(self.0))
                })
            {
                matched += 1;
            }
        }
        Ok((total, matched, counts))
    }
}

fn scan(run: &Run, query: &str, viewer: bool) -> Result<Option<Value>> {
    let record: Value = serde_json::from_reader(fs::File::open(run.path.join("run.json"))?)?;
    if !record.is_object() {
        return Err("invalid run record".into());
    }
    let path = run.path.join("vulnerabilities.json");
    let (total, matched, counts) = if regular(&path)?.is_some() {
        let mut input = BufReader::new(fs::File::open(path)?);
        if input.fill_buf()?.starts_with(&[0xef, 0xbb, 0xbf]) {
            input.consume(3);
        }
        let mut de = serde_json::Deserializer::from_reader(input);
        let stats = de.deserialize_seq(Findings(query))?;
        de.end()?;
        stats
    } else {
        (0, 0, [0; 4])
    };
    let targets: Vec<_> = record["targets_info"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v["original"].as_str())
        .collect();
    let status = record["status"].as_str().unwrap_or("unknown");
    if viewer {
        let finished = strix_viewer::finished(&record);
        return Ok(Some(json!({
            "name":record["run_name"].as_str().filter(|v|!v.is_empty()).unwrap_or(&run.name),
            "target":targets.iter().find(|s|!s.is_empty()),
            "scan_mode":record["scan_mode"], "status":record["status"],
            "start_time":record["start_time"], "end_time":record["end_time"], "finished":finished,
            "severity_counts":{"critical":counts[0],"high":counts[1],"medium":counts[2],"low":counts[3]}
        })));
    }
    if matched == 0
        && !targets
            .iter()
            .copied()
            .chain([
                run.name.as_str(),
                status,
                record["run_name"].as_str().unwrap_or(""),
            ])
            .any(|s| s.to_lowercase().contains(query))
    {
        return Ok(None);
    }
    let mut result = json!({"name":run.name,"targets":targets,"status":status,"start_time":record["start_time"],"end_time":record["end_time"],"findings":total});
    if !query.is_empty() {
        result["matching_findings"] = json!(matched);
    }
    Ok(Some(result))
}

pub fn list(base: Option<&String>, query: &str) -> Result<()> {
    let base = base.map_or(Path::new("strix_runs"), Path::new);
    let mut result = Vec::new();
    let query = query.to_lowercase();
    for run in runs(base)? {
        match scan(&run, &query, false) {
            Ok(Some(summary)) => result.push(summary),
            Ok(None) => {}
            Err(e) => return Err(format!("cannot read {:?}: {e}", run.name).into()),
        }
    }
    serde_json::to_writer_pretty(std::io::stdout().lock(), &result)?;
    println!();
    Ok(())
}

/// Locked callers can count regular records, but never read their contents.
pub fn viewer_history(base: &Path, locked: bool) -> Result<Value> {
    let records = if base.is_dir() {
        enumerate(base, locked)?
    } else {
        vec![]
    };
    let mut entries = Vec::new();
    if !locked {
        for run in &records {
            if let Some(data) = scan(run, "", true)? {
                entries.push(data);
            }
        }
    }
    Ok(json!({"locked":locked, "count":records.len(), "runs":entries}))
}

pub(super) fn ordered_names(base: &Path) -> Result<Vec<String>> {
    if !base.is_dir() {
        return Ok(Vec::new());
    }
    Ok(enumerate(base, true)?.into_iter().map(|r| r.name).collect())
}

pub fn names(base: &Path) -> Result<()> {
    let names = ordered_names(base)?;
    serde_json::to_writer(std::io::stdout().lock(), &names)?;
    Ok(())
}

// For the saved-run picker only. A damaged artifact must not hide other entries.
struct Titles;
impl<'de> Visitor<'de> for Titles {
    type Value = (usize, String);
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a findings array")
    }
    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let (mut total, mut best, mut title) = (0, 5, String::new());
        while let Some(row) = seq.next_element::<Value>()? {
            total += 1;
            if !row.is_object() {
                continue;
            }
            let rank = match row["severity"].as_str() {
                Some("critical") => 0,
                Some("high") => 1,
                Some("medium") => 2,
                Some("low") => 3,
                _ => 4,
            };
            if rank < best {
                best = rank;
                let raw = row["title"].as_str().unwrap_or("");
                let end = [" via ", " on ", " ("]
                    .iter()
                    .filter_map(|marker| raw.find(marker))
                    .min()
                    .unwrap_or(raw.len());
                title = raw[..end].to_owned();
            }
        }
        Ok((total, title))
    }
}

fn title_and_count(path: &Path) -> Result<(usize, String)> {
    let Some(meta) = regular(path)? else {
        return Ok(Default::default());
    };
    // Use slice parsing for small artifacts, stream larger arrays one row at a time.
    const LIMIT: u64 = 4 * 1024 * 1024;
    let file = fs::File::open(path)?;
    if meta.len() <= LIMIT {
        use std::io::Read;
        let mut data = Vec::with_capacity(meta.len() as usize);
        file.take(LIMIT + 1).read_to_end(&mut data)?;
        if data.len() as u64 > LIMIT {
            return Err("findings changed during read".into());
        }
        let mut de = serde_json::Deserializer::from_slice(&data);
        let result = de.deserialize_seq(Titles)?;
        de.end()?;
        return Ok(result);
    }
    let mut de = serde_json::Deserializer::from_reader(BufReader::new(file));
    let result = de.deserialize_seq(Titles)?;
    de.end()?;
    Ok(result)
}

fn picker_row(run: &Run) -> Value {
    let record: Value = fs::File::open(run.path.join("run.json"))
        .ok()
        .and_then(|f| serde_json::from_reader(BufReader::new(f)).ok())
        .unwrap_or_default();
    let field = |key: &str| record[key].as_str().filter(|v| !v.is_empty());
    let instruction = field("user_instruction")
        .or_else(|| field("instruction"))
        .unwrap_or("")
        .trim()
        .split(['\n', '\r', '\u{2028}', '\u{2029}'])
        .next()
        .unwrap_or("");
    let mut originals = record["targets_info"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["original"].as_str().filter(|s| !s.is_empty()));
    let target = if let Some(first) = originals.next() {
        match originals.count() {
            0 => first.to_owned(),
            n => format!("{first} +{n} more"),
        }
    } else if let Some(mount) = field("workspace_mount") {
        format!("{mount} (workspace)")
    } else {
        instruction.to_owned()
    };
    let (findings, short) =
        title_and_count(&run.path.join("vulnerabilities.json")).unwrap_or_default();
    let title = if instruction.is_empty() {
        short.as_str()
    } else {
        instruction
    };
    // The picker needs only the presence of local state, never its contents.
    let state = run.path.join(".state");
    let resumable = state.symlink_metadata().is_ok_and(|m| m.is_dir())
        && state
            .join("agents.json")
            .symlink_metadata()
            .is_ok_and(|m| m.is_file());
    json!({"run_name":run.name,"resumable":resumable,"target":target,"started_at":field("start_time").unwrap_or(""),
        "ended_at":field("end_time").unwrap_or(""),"status":field("status").unwrap_or("unknown"),
        "findings":findings,"title":title})
}

pub fn summaries(base: &Path) -> Result<()> {
    let rows: Vec<_> = if base.is_dir() {
        enumerate(base, true)?.iter().map(picker_row).collect()
    } else {
        vec![]
    };
    serde_json::to_writer(std::io::stdout().lock(), &rows)?;
    Ok(())
}
