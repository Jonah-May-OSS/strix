//! Index UTF-8 byte ranges, retaining no evidence or rendered descriptions.
use crate::Result;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::Path,
};

const SEVERITIES: [&str; 4] = ["critical", "high", "medium", "low"];
const PAGE: usize = 50;

#[derive(Deserialize)]
struct Fields {
    #[serde(default)]
    id: Value,
    #[serde(default)]
    severity: Value,
}

// Skip large evidence and descriptions when rendering list rows.
#[derive(Deserialize)]
struct Summary {
    #[serde(default)]
    title: Value,
    #[serde(default)]
    target: Value,
}

struct Entry {
    id: String,
    start: u64,
    len: usize,
    level: usize,
}

#[derive(Default)]
pub struct Index {
    entries: Vec<Entry>,
    counts: [usize; 4],
}

// Stop before the next token. The same reader feeds serde, so offsets include
// whitespace and CRLF even when records span several buffers.
fn token(input: &mut impl BufRead, offset: &mut u64) -> Result<Option<u8>> {
    loop {
        let buf = input.fill_buf()?;
        if buf.is_empty() {
            return Ok(None);
        }
        let n = buf
            .iter()
            .take_while(|c| matches!(c, b' ' | b'\n' | b'\r' | b'\t'))
            .count();
        if n == 0 {
            return Ok(Some(buf[0]));
        }
        input.consume(n);
        *offset += n as u64;
    }
}

fn parse_record(buf: &[u8]) -> serde_json::Result<(Fields, usize)> {
    let mut stream = serde_json::Deserializer::from_slice(buf).into_iter::<Fields>();
    let row = stream
        .next()
        .expect("token already found an opening brace")?;
    Ok((row, stream.byte_offset()))
}

impl Index {
    pub fn open(path: &Path) -> Result<Self> {
        if !path.try_exists()? {
            return Ok(Self::default());
        }
        let mut input = BufReader::with_capacity(128 * 1024, File::open(path)?);
        let mut offset = 0;
        if input.fill_buf()?.starts_with(&[0xef, 0xbb, 0xbf]) {
            input.consume(3);
            offset = 3;
        }
        if token(&mut input, &mut offset)? != Some(b'[') {
            return Err("expected findings array".into());
        }
        input.consume(1);
        offset += 1;
        let mut groups: [Vec<Entry>; 4] = Default::default();
        let mut number = 0;
        loop {
            let next = token(&mut input, &mut offset)?;
            if next == Some(b']') {
                break;
            }
            if number > 0 {
                if next != Some(b',') {
                    return Err("missing separator".into());
                }
                input.consume(1);
                offset += 1;
            }
            if token(&mut input, &mut offset)? != Some(b'{') {
                return Err("expected finding".into());
            }
            // Parse directly from the buffered slice on the common path. Only
            // records crossing a refill need serde's byte-by-byte reader.
            let (row, len) = match parse_record(input.fill_buf()?) {
                Ok((row, len)) => {
                    input.consume(len);
                    (row, len)
                }
                Err(error) if error.is_eof() => {
                    let mut stream =
                        serde_json::Deserializer::from_reader(&mut input).into_iter::<Fields>();
                    let row = stream.next().ok_or("missing finding")??;
                    (row, stream.byte_offset())
                }
                Err(error) => return Err(error.into()),
            };
            number += 1;
            let id = match row.id {
                Value::String(id) if !id.is_empty() => id,
                _ => format!("vuln-{number}"),
            };
            let severity = row.severity.as_str().unwrap_or("").trim();
            let level = SEVERITIES
                .iter()
                .position(|s| severity.eq_ignore_ascii_case(s))
                .unwrap_or(3);
            groups[level].push(Entry {
                id,
                start: offset,
                len,
                level,
            });
            offset += len as u64;
        }
        input.consume(1);
        if token(&mut input, &mut offset)?.is_some() {
            return Err("unexpected trailing data".into());
        }
        let counts = groups.each_ref().map(Vec::len);
        let mut entries = Vec::with_capacity(number);
        for group in groups {
            entries.extend(group);
        }
        Ok(Self { entries, counts })
    }

    pub fn page(&self, path: &Path, page: usize, selected: Option<&str>) -> Result<Value> {
        let total = self.entries.len();
        let page = page.min(total.div_ceil(PAGE).max(1));
        let mut items = Vec::new();
        let mut detail = Value::Null;
        if page != 0 && total != 0 {
            let mut file = File::open(path)?;
            let mut buffer = Vec::new();
            let chosen =
                selected.and_then(|key| self.entries.iter().position(|entry| entry.id == key));
            let start = (page - 1) * PAGE;
            let visible = &self.entries[start..(start + PAGE).min(total)];
            let mut read = |entry: &Entry, buffer: &mut Vec<u8>| -> Result<()> {
                file.seek(SeekFrom::Start(entry.start))?;
                buffer.resize(entry.len, 0);
                file.read_exact(buffer)?;
                Ok(())
            };
            if let Some(i) = chosen {
                let entry = &self.entries[i];
                read(entry, &mut buffer)?;
                detail = serde_json::from_slice(&buffer)?;
                if !detail.is_object() {
                    return Err("stale index".into());
                }
                detail["id"] = json!(entry.id);
            }
            for (offset, entry) in visible.iter().enumerate() {
                let row = if chosen == Some(start + offset) {
                    Summary {
                        title: detail["title"].clone(),
                        target: detail["target"].clone(),
                    }
                } else {
                    read(entry, &mut buffer)?;
                    serde_json::from_slice(&buffer)?
                };
                items.push(json!({
                    "id":entry.id, "severity":SEVERITIES[entry.level],
                    "title":row.title.as_str().unwrap_or("Untitled finding"),
                    "target":row.target.as_str()
                }));
            }
        }
        let counts: serde_json::Map<_, _> = SEVERITIES
            .iter()
            .zip(self.counts)
            .map(|(s, n)| (s.to_string(), json!(n)))
            .collect();
        Ok(
            json!({"total":total,"counts":counts,"page":page,"pageSize":PAGE,"items":items,"detail":detail}),
        )
    }
}

#[test]
fn index_preserves_utf8_across_buffer_boundaries() -> Result<()> {
    let path = std::env::temp_dir().join(format!("saved-index-{}.json", std::process::id()));
    let prefix = "\u{feff}[{\"id\":\"a\",\"title\":\"";
    for offset in [131071, 131072, 131073] {
        let title = format!("{}🎵", "a".repeat(offset - prefix.len()));
        std::fs::write(&path, format!("{prefix}{title}\"}}]"))?;
        let data = Index::open(&path)?.page(&path, 1, Some("a"))?;
        assert_eq!(data["detail"]["title"], title);
    }
    std::fs::remove_file(path)?;
    Ok(())
}
