//! Rebuild saved report artifacts without copying private viewer state.
use crate::{export, render, rows, Result};
use serde::de::{Error, SeqAccess, Visitor};
use serde::Deserializer;
use serde_json::Value;
use std::{
    collections::HashSet,
    fmt, fs,
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::Path,
};

fn source(path: &Path) -> io::Result<fs::File> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular report file",
        ));
    }
    fs::File::open(path)
}

pub(crate) fn output(path: &Path) -> io::Result<BufWriter<fs::File>> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map(BufWriter::new)
}

pub fn write(input: &Path, dest: &Path) -> Result<()> {
    let mut reader = BufReader::new(source(&input.join("vulnerabilities.json"))?);
    if reader.fill_buf()?.starts_with(&[0xef, 0xbb, 0xbf]) {
        reader.consume(3);
    }
    produce(reader, Some(input), dest, Markdown::Export).map(|_| ())
}

/// The private pipe carries one line of previously published IDs, then the
/// complete JSON array. Only the new Markdown files are staged.
pub fn stage(mut input: impl BufRead, dest: &Path) -> Result<usize> {
    let mut first = String::new();
    input.read_line(&mut first)?;
    let saved: HashSet<String> = serde_json::from_str(&first)?;
    produce(input, None, dest, Markdown::Except(saved))
}

pub(crate) fn stage_changes(
    input: impl BufRead,
    dest: &Path,
    root: Option<&Path>,
) -> Result<usize> {
    let plan = match root {
        Some(root) => Markdown::Compare(root),
        None => Markdown::Except(HashSet::new()),
    };
    produce(input, None, dest, plan)
}

enum Markdown<'a> {
    Export,
    Except(HashSet<String>),
    Compare(&'a Path),
}

impl Markdown<'_> {
    fn stage(&self, dest: &Path, name: &str, id: &str, row: &Value) -> Result<()> {
        if matches!(self, Self::Except(ids) if ids.contains(id)) {
            return Ok(());
        }
        let md = render::markdown(row)?;
        if let Self::Compare(root) = self {
            if matches_file(&root.join(name), md.as_bytes())? {
                return Ok(());
            }
        }
        let mut file = output(&dest.join(name))?;
        file.write_all(md.as_bytes())?;
        Ok(file.flush()?)
    }
}

// Check the generated file itself across worker restarts and partial saves.
fn matches_file(path: &Path, expected: &[u8]) -> io::Result<bool> {
    use std::io::Read;
    let mut file = match source(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut buffer = [0u8; 8192];
    for chunk in expected.chunks(buffer.len()) {
        let slice = &mut buffer[..chunk.len()];
        match file.read_exact(slice) {
            Ok(()) if slice == chunk => (),
            Ok(()) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(file.read(&mut buffer[..1])? == 0)
}

fn produce(
    reader: impl BufRead,
    input: Option<&Path>,
    dest: &Path,
    markdown: Markdown<'_>,
) -> Result<usize> {
    let dir = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.create(dest)?;
    let result = (|| -> Result<usize> {
        dir.create(dest.join("vulnerabilities"))?;
        let mut saved_sarif = false;
        if let Some(input) = input {
            for name in [
                "run.json",
                "penetration_test_report.md",
                "coverage.json",
                "findings.sarif",
            ] {
                let mut file = match source(&input.join(name)) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    other => other?,
                };
                let mut out = output(&dest.join(name))?;
                io::copy(&mut file, &mut out)?;
                out.flush()?;
                saved_sarif |= name == "findings.sarif";
            }
        }
        let mut de = serde_json::Deserializer::from_reader(reader);
        let count = de.deserialize_seq(Bundle {
            dest,
            saved_sarif,
            markdown,
        })?;
        de.end()?;
        Ok(count)
    })();
    if result.is_err() {
        // Only reached after exclusive creation of this private directory.
        fs::remove_dir_all(dest)?;
    }
    result
}

struct Bundle<'a> {
    dest: &'a Path,
    saved_sarif: bool,
    markdown: Markdown<'a>,
}

pub(crate) fn valid_id(id: &str) -> bool {
    let upper = id.to_ascii_uppercase();
    (1..=160).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && !matches!(upper.as_str(), "CON" | "AUX" | "NUL" | "PRN")
        && !(upper.len() == 4
            && upper.ends_with(|c: char| c.is_ascii_digit())
            && (upper.starts_with("COM") || upper.starts_with("LPT")))
}

impl<'de> Visitor<'de> for Bundle<'_> {
    type Value = usize;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an array of saved findings")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<usize, A::Error> {
        let mut index = Vec::new();
        let mut ids = HashSet::new();
        let mut counts = [0; 4];
        let mut streams = Vec::new();
        for (mode, name) in [
            ("json", "vulnerabilities.json"),
            ("html", "findings.html"),
            ("sarif", "findings.sarif"),
        ] {
            if (!matches!(self.markdown, Markdown::Export) && mode != "json")
                || (self.saved_sarif && mode == "sarif")
            {
                continue;
            }
            let mut out = output(&self.dest.join(name)).map_err(A::Error::custom)?;
            export::begin(mode, &mut out).map_err(A::Error::custom)?;
            streams.push((mode, out));
        }
        while let Some(row) = seq.next_element::<Value>()? {
            let id = row["id"].as_str().unwrap_or_default();
            if !valid_id(id) || !ids.insert(id.to_ascii_lowercase()) {
                return Err(A::Error::custom("unsafe or duplicate finding ID"));
            }
            let name = format!("vulnerabilities/{id}.md");
            self.markdown
                .stage(self.dest, &name, id, &row)
                .map_err(A::Error::custom)?;
            let severity = row["severity"].as_str().unwrap_or_default();
            let level = rows::bucket(Some(severity));
            counts[level] += 1;
            for (mode, out) in &mut streams {
                export::record(mode, out, &row, index.is_empty(), level)
                    .map_err(A::Error::custom)?;
            }
            let rank = ["critical", "high", "medium", "low", "info"]
                .iter()
                .position(|s| *s == severity)
                .unwrap_or(5);
            let time = render::text(&row["timestamp"]);
            let cells = [
                id,
                &render::text(&row["title"]),
                &severity.to_uppercase(),
                &time,
                &name,
            ]
            .map(export::csv);
            index.push((rank, time, cells.join(",")));
        }
        for (mode, mut out) in streams {
            export::finish(mode, &mut out, counts).map_err(A::Error::custom)?;
            out.flush().map_err(A::Error::custom)?;
        }
        index.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut file = output(&self.dest.join("vulnerabilities.csv")).map_err(A::Error::custom)?;
        file.write_all(b"id,title,severity,timestamp,file\r\n")
            .map_err(A::Error::custom)?;
        for (_, _, line) in index {
            write!(file, "{line}\r\n").map_err(A::Error::custom)?;
        }
        file.flush().map_err(A::Error::custom)?;
        Ok(ids.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn incremental_indexes_and_csv_guards() -> Result<()> {
        let dest = std::env::temp_dir().join(format!("writer-{}", std::process::id()));
        let mut data =
            vec![json!({"id":"existing","title":"Inventory","severity":"low","timestamp":"today"})];
        for (n, prefix) in ["=", "+", "@", "-", "\t", "\r", "  ="].iter().enumerate() {
            data.push(
                json!({"id":format!("item-{n}"),"severity":"high","title":format!("{prefix}1+1")}),
            );
        }
        stage(format!("[\"existing\"]\n{}", json!(data)).as_bytes(), &dest)?;
        assert!(!dest.join("vulnerabilities/existing.md").exists());
        let csv = fs::read_to_string(dest.join("vulnerabilities.csv"))?;
        assert!(csv.ends_with("\"vulnerabilities/existing.md\"\r\n"));
        assert!(!csv.contains("\r\r\n"));
        assert!(csv.contains("\"Inventory\""));
        for (n, prefix) in ["=", "+", "@", "-", "\t", "\r", "  ="].iter().enumerate() {
            assert!(csv.contains(&format!("\"'{prefix}1+1\"")));
            assert!(dest.join(format!("vulnerabilities/item-{n}.md")).is_file());
        }
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(dest.join("vulnerabilities.json"))?)?,
            json!(data)
        );
        fs::remove_dir_all(&dest)?;
        Ok(())
    }
}
