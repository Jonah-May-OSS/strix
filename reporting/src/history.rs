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
    let mut result = vec![];
    for item in fs::read_dir(base)? {
        let item = item?;
        if !item.file_type()?.is_dir() {
            continue;
        }
        let path = item.path();
        let Some(meta) = regular(&path.join("run.json"))? else {
            continue;
        };
        result.push(Run {
            modified: meta.modified()?,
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
        let finished = matches!(status, "completed" | "stopped" | "failed" | "interrupted")
            && record["end_time"].as_str().is_some_and(|s| !s.is_empty());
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

pub fn viewer_history(base: &Path) -> Result<()> {
    let mut entries = Vec::new();
    for run in runs(base)? {
        if let Some(data) = scan(&run, "", true)? {
            entries.push(data);
        }
    }
    serde_json::to_writer(
        std::io::stdout().lock(),
        &json!({
            "locked":false, "count":entries.len(), "runs":entries
        }),
    )?;
    Ok(())
}
