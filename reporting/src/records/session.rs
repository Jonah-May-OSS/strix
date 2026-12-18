//! The private records worker owns the accounting ledger and the report files.
//! A worker restart can replay the compact checkpoint without reading the files again.
use super::{dispatch, findings, path, provenance, publication, read};
use crate::{usage::ledger, Result};
use serde_json::{value::RawValue, Value};
use sha2::{Digest, Sha256};
use std::io::Write;

#[derive(serde::Deserialize)]
struct Sections<'a> {
    scan_results: Option<Value>,
    #[serde(borrow)]
    start_time: Option<&'a RawValue>,
    #[serde(borrow)]
    end_time: Option<&'a RawValue>,
    #[serde(borrow, default, deserialize_with = "usage_field")]
    llm_usage: Option<&'a RawValue>,
}

// An explicit JSON null still has a source span to replace.
fn usage_field<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<&'de RawValue>, D::Error> {
    use serde::Deserialize;
    <&RawValue>::deserialize(input).map(Some)
}

#[derive(Default)]
pub(super) struct Session {
    cache: provenance::Cache,
    ledger: ledger::Worker,
}

impl Session {
    pub(super) fn request(&mut self, line: &str) -> Result<String> {
        if let Some(input) = line.strip_prefix("ledger\t") {
            let mut output = Vec::new();
            self.ledger.reply(input, &mut output)?;
            return Ok(String::from_utf8(output)?);
        }
        if let Some(input) = line.strip_prefix("restore\t") {
            return self.restore(input);
        }
        if let Some(input) = line.strip_prefix("publish-accounted\t") {
            // The fifth separator starts the journal. An offset mismatch must
            // never write a partial snapshot before the host can replay it.
            let (end, _) = input
                .match_indices('\t')
                .nth(4)
                .ok_or("missing accounting journal")?;
            let mut usage = Vec::new();
            self.ledger.publication(&input[end + 1..], &mut usage)?;
            if usage == b"replay" {
                return Ok("replay".into());
            }
            let usage = std::str::from_utf8(&usage)?;
            // Keep the recovery checkpoint on the private pipe. Only the last
            // field is the public usage document.
            let record = usage.rsplit('\t').next().unwrap_or_default();
            let result = publication::save(&input[..end], &mut self.cache, Some(record))?;
            return Ok(format!("{usage}\t{result}"));
        }
        Ok(dispatch(line, &mut self.cache)?)
    }

    fn restore(&mut self, input: &str) -> Result<String> {
        let (file, options) = input.split_once('\t').ok_or("missing import settings")?;
        let (header, confirmation) = match options.split_once('\t') {
            Some((header, digest)) => (header, Some(digest)),
            None => (options, None),
        };
        let file = path(file)?;
        let record = read(&file)
            .map_err(|e| format!("run.json at {} is unreadable: {e}", file.display()))?;
        if record == "null" {
            return Ok(record);
        }
        let sections: Sections = serde_json::from_str(&record)?;
        let index = file.with_file_name("vulnerabilities.json");
        let rows = findings::load(&index).map_err(|error| {
            format!(
                "vulnerabilities.json at {} is corrupt or unreadable ({error}). Refusing to overwrite prior findings.",
                index.display()
            )
        })?;
        // Validate both inputs before importing counters. No saved material
        // is retained between the two calls needed for legacy model pricing.
        let fingerprint = || -> Result<String> {
            let mut hash = Sha256::new();
            hash.update(record.as_bytes());
            hash.update([0]);
            serde_json::to_writer(&mut hash, &rows)?;
            Ok(format!("{:x}", hash.finalize()))
        };
        if let Some(expected) = confirmation {
            if expected != fingerprint()? {
                return Err("report changed during legacy pricing".into());
            }
        }

        let mut out = Vec::with_capacity(record.len() + 128);
        if record == "{}" {
            out.extend_from_slice(br#"empty"#);
            out.extend_from_slice(b"\t{\"record\":{}");
        } else {
            let usage = sections
                .llm_usage
                .map(RawValue::get)
                .filter(|v| v.starts_with('{'))
                .unwrap_or("{}");
            self.ledger.restore(
                header,
                usage,
                confirmation.is_some(),
                &mut out,
                |out, canonical| {
                    // Write straight into the final frame. Leave numbers outside
                    // the usage field in their original spelling.
                    out.extend_from_slice(br#"{"record":"#);
                    if let Some(raw) = sections.llm_usage {
                        let text = raw.get();
                        let start = text.as_ptr() as usize - record.as_ptr() as usize;
                        out.extend_from_slice(&record.as_bytes()[..start]);
                        serde_json::to_writer(&mut *out, &canonical)?;
                        out.extend_from_slice(&record.as_bytes()[start + text.len()..]);
                    } else {
                        out.extend_from_slice(br#"{"llm_usage":"#);
                        serde_json::to_writer(&mut *out, &canonical)?;
                        out.push(b',');
                        out.extend_from_slice(&record.as_bytes()[1..]);
                    }
                    Ok(())
                },
            )?;
            if out.starts_with(b"price\t") {
                write!(out, "\t{}", fingerprint()?)?;
                return Ok(String::from_utf8(out)?);
            }
        }
        // Only present and well-typed fields replace existing host values.
        for (name, raw) in [
            ("start_time", sections.start_time),
            ("end_time", sections.end_time),
        ] {
            if let Some(raw) = raw.filter(|v| v.get().starts_with('"')) {
                write!(out, ",\"{name}\":{}", raw.get())?;
            }
        }
        if let Some(results) = sections.scan_results.as_ref().filter(|v| v.is_object()) {
            out.extend_from_slice(br#","markdown":"#);
            serde_json::to_writer(&mut out, &crate::render::sections(results))?;
        }
        if !rows.is_null() {
            out.extend_from_slice(br#","findings":"#);
            serde_json::to_writer(&mut out, &rows)?;
        }
        out.push(b'}');
        Ok(String::from_utf8(out)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::tests::Fixture;
    use serde_json::json;
    use std::fs;

    #[test]
    fn one_restore_replaces_only_the_public_usage_and_seeds_a_replayable_ledger() -> Result<()> {
        let root = Fixture::new();
        let file = root.0.join("run.json");
        let path = json!(file);
        let header = json!({"mode":"import","id":"saved","subscription":false,"offset":0});
        let raw = r#"{"start_time":"then","end_time":null,"llm_usage":{"cost":1.2300e-1,"requests":1,"secret":"private"},"large":18446744073709551619}"#;
        fs::write(&file, raw)?;
        let mut session = Session::default();
        let reply = session.request(&format!("restore\t{path}\t{header}"))?;
        assert!(!reply.contains("private"));
        assert!(reply.contains("18446744073709551619"));
        let mut fields = reply.split('\t');
        assert_eq!(fields.next(), Some("ready"));
        let checkpoint = fields.next().unwrap();
        let saved: Value = serde_json::from_str(fields.next().unwrap())?;
        assert!(fields.next().is_none());
        assert_eq!(saved["start_time"], "then");
        assert!(saved.get("end_time").is_none());
        let usage = &saved["record"]["llm_usage"];
        assert_eq!(usage["cost"], 0.123);
        let mut query = json!({"id":"saved","mode":"record","subscription":false,"offset":1});
        let same = session.request(&format!("ledger\t{query}\t"))?;
        assert_eq!(serde_json::from_str::<Value>(&same)?, *usage);
        query["offset"] = json!(0);
        assert_eq!(
            Session::default().request(&format!("ledger\t{query}\t{checkpoint}"))?,
            same
        );
        assert_eq!(fs::read_to_string(file)?, raw);
        Ok(())
    }

    #[test]
    fn legacy_quote_confirmation_is_bound_to_the_saved_inputs() -> Result<()> {
        let root = Fixture::new();
        let file = root.0.join("run.json");
        let index = root.0.join("vulnerabilities.json");
        let record = json!({"llm_usage":{"observed_cost":1.5,"agents":[
            {"agent_id":"a","model":"local","cost":1.5,"input_tokens":100,"notes":"private"}]}});
        fs::write(&file, record.to_string())?;
        let mut header = json!({"mode":"import","id":"saved","subscription":false,"offset":0});
        let path = json!(file);
        let mut worker = Session::default();
        let first = worker.request(&format!("restore\t{path}\t{header}"))?;
        assert!(!first.contains("private"));
        let (quotes, proof) = first.rsplit_once('\t').unwrap();
        assert!(quotes.starts_with("price\t"));
        assert_eq!(proof.len(), 64);
        header["quotes"] = json!([0.05]);
        let request = format!("restore\t{path}\t{header}");
        assert!(worker.request(&request).is_err());
        let confirm = format!("{request}\t{proof}");
        fs::write(&index, "[]")?;
        assert!(worker
            .request(&confirm)
            .unwrap_err()
            .to_string()
            .contains("changed"));
        fs::remove_file(&index)?;
        fs::write(&file, "{}")?;
        assert!(worker.request(&confirm).is_err());
        fs::write(&file, record.to_string())?;
        let restored = Session::default().request(&confirm)?;
        let result: Value = serde_json::from_str(restored.rsplit('\t').next().unwrap())?;
        assert_eq!(
            result["record"]["llm_usage"]["agents"][0]["estimated_cost"],
            1.5
        );
        Ok(())
    }

    #[test]
    fn publish_replays_before_touching_files_and_embeds_only_acknowledged_usage() -> Result<()> {
        let root = Fixture::new();
        let file = root.0.join("run.json");
        let path = json!(file);
        let mut session = Session::default();
        let mut header = json!({"mode":"record","subscription":false,"id":"run","offset":1});
        let prefix = format!(
            "publish-accounted\t{path}\t{{\"extra\":18446744073709551619}}\tnull\t[]\tnull"
        );
        assert_eq!(session.request(&format!("{prefix}\t{header}\t"))?, "replay");
        assert!(!file.exists());
        assert!(!root.0.join("findings.sarif").exists());
        header["offset"] = json!(0);
        let event = json!({"kind":"observed","cost":1.75});
        let first = session.request(&format!("{prefix}\t{header}\t{event}"))?;
        let (usage, receipt) = first.split_once('\t').unwrap();
        assert_eq!(serde_json::from_str::<Value>(usage)?["cost"], 1.75);
        assert_eq!(
            serde_json::from_str::<Value>(receipt)?["warnings"],
            json!([])
        );
        let disk = read(&file)?;
        assert!(disk.contains("18446744073709551619"));
        assert_eq!(
            serde_json::from_str::<Value>(&disk)?["llm_usage"],
            serde_json::from_str::<Value>(usage)?
        );
        header["offset"] = json!(1);
        let again = session.request(&format!("{prefix}\t{header}\t"))?;
        assert_eq!(first, again);
        header["mode"] = json!("delta");
        assert!(session.request(&format!("{prefix}\t{header}\t")).is_err());
        header["mode"] = json!("record");
        assert!(session
            .request(&format!(
                "publish-accounted\t{path}\t{{\"llm_usage\":null}}\tnull\t[]\tnull\t{header}\t"
            ))
            .is_err());
        assert_eq!(read(&file)?, disk);
        Ok(())
    }

    #[test]
    fn publication_keeps_compaction_out_of_public_records() -> Result<()> {
        let root = Fixture::new();
        let file = root.0.join("run.json");
        let path = json!(file);
        let mut session = Session::default();
        let header = json!({"id":"run","offset":0,"mode":"record","subscription":false});
        let updates = "\t{\"kind\":\"observed\",\"cost\":0.25}".repeat(2300);
        let response = session.request(&format!(
            "publish-accounted\t{path}\t{{}}\tnull\t[]\tnull\t{header}{updates}"
        ))?;
        let parts: Vec<_> = response.split('\t').collect();
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0], "compact");
        let disk = read(&file)?;
        assert!(!disk.contains("baseline"));
        assert!(!disk.contains(parts[1]));
        assert_eq!(
            serde_json::from_str::<Value>(&disk)?,
            json!({"llm_usage":serde_json::from_str::<Value>(parts[3])?})
        );
        assert_eq!(serde_json::from_str::<Value>(parts[3])?["cost"], 575.0);
        Ok(())
    }
}
