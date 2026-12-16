use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::fmt;
use std::io::{self, BufRead, BufReader, BufWriter, Write};

mod render;

#[derive(Deserialize)]
struct Severity {
    #[serde(default)]
    severity: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Ticket {
    id: Option<String>,
    title: Value,
    severity: Value,
    cvss: Value,
    description: Value,
    impact: Value,
    remediation_steps: Value,
}

struct Rows<'a, W> {
    mode: &'a str,
    id: &'a str,
    out: W,
}

impl<'de, W: Write> Visitor<'de> for Rows<'_, W> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an array of finding objects")
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut rows: A) -> Result<(), A::Error> {
        let out = &mut self.out;
        if self.mode == "summary" {
            let mut n = [0u64; 4];
            while let Some(row) = rows.next_element::<Severity>()? {
                let index = match row
                    .severity
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "critical" => 0,
                    "high" => 1,
                    "medium" => 2,
                    _ => 3,
                };
                n[index] += 1;
            }
            let counts = json!({"critical":n[0],"high":n[1],"medium":n[2],"low":n[3]});
            return serde_json::to_writer(out, &counts).map_err(de::Error::custom);
        }
        if matches!(self.mode, "github" | "jira") {
            // Keep scanning after the first match so a duplicate ID fails closed.
            let mut selected = None;
            while let Some(ticket) = rows.next_element::<Ticket>()? {
                if ticket.id.as_deref() == Some(self.id) && selected.replace(ticket).is_some() {
                    return Err(de::Error::custom("duplicate finding ID"));
                }
            }
            let row = selected.ok_or_else(|| de::Error::custom("unknown finding ID"))?;
            let payload = render::ticket(&row, self.mode).map_err(de::Error::custom)?;
            return serde_json::to_writer(out, &payload).map_err(de::Error::custom);
        }
        let mut first = true;
        if self.mode == "json" {
            out.write_all(b"[").map_err(de::Error::custom)?;
        }
        while let Some(row) = rows.next_element::<Value>()? {
            if !row.is_object() {
                return Err(de::Error::custom("expected an object"));
            }
            match self.mode {
                "json" => {
                    if !first {
                        out.write_all(b",").map_err(de::Error::custom)?;
                    }
                    serde_json::to_writer(&mut *out, &row).map_err(de::Error::custom)?;
                }
                "markdown" => {
                    if !first {
                        out.write_all(b"\n").map_err(de::Error::custom)?;
                    }
                    let md = render::markdown(&row).map_err(de::Error::custom)?;
                    out.write_all(md.as_bytes()).map_err(de::Error::custom)?;
                }
                _ => unreachable!("mode validated at startup"),
            }
            first = false;
        }
        if self.mode == "json" {
            out.write_all(b"]").map_err(de::Error::custom)?;
        }
        Ok(())
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    match (mode, args.len()) {
        ("summary" | "json" | "markdown", 2) | ("github" | "jira", 3) => {}
        _ => {
            return Err(
                "usage: report-bench summary|json|markdown FILE or github|jira FILE FINDING_ID"
                    .into(),
            )
        }
    }
    let mut file = BufReader::with_capacity(65536, std::fs::File::open(&args[1])?);
    if file.fill_buf()?.starts_with(&[0xef, 0xbb, 0xbf]) {
        file.consume(3);
    }
    let mut out = BufWriter::with_capacity(65536, io::stdout().lock());
    let mut de = serde_json::Deserializer::from_reader(file);
    de.deserialize_seq(Rows {
        mode,
        id: args.get(2).map(String::as_str).unwrap_or(""),
        out: &mut out,
    })?;
    de.end()?;
    out.flush()?;
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
