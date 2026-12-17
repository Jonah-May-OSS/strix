//! Encode terminal control state and bounded collection frames.
use super::{copy, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const FRAME_LIMIT: usize = 4 * 1024 * 1024;

/// Fingerprint only the displayed state. Revisions and object insertion order
/// must not make an otherwise identical snapshot look new.
pub(super) fn state_frame(input: &str) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let (version, revision, source): (u64, u64, Value) = serde_json::from_str(input)?;
    let mut frame = serde_json::json!({
        "version": version, "type": "state", "payload": {
            "revision":revision,
            "state":copy(&super::state(source)?, None, 0)
        }
    });
    // Preserve the original display order on the wire, then canonicalize for hashing.
    let mut out = serde_json::to_vec(&frame)?;
    let state = &mut frame["payload"]["state"];
    state.sort_all_objects();
    let mut digest = Sha256::new();
    serde_json::to_writer(&mut digest, &state)?;
    out.push(b'\t');
    out.extend(format!("{:x}", digest.finalize()).as_bytes());
    Ok(out)
}

#[derive(Deserialize)]
struct Batch {
    version: u64,
    collection: String,
    revision: u64,
    base_revision: Option<u64>,
    offset: usize,
    total: usize,
    rows: Vec<Value>,
}

#[derive(Serialize)]
struct Frame<'a> {
    version: u64,
    r#type: &'static str,
    payload: Payload<'a>,
}

#[derive(Serialize)]
struct Payload<'a> {
    collection: &'a str,
    revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_revision: Option<u64>,
    cursor: usize,
    next_cursor: usize,
    done: bool,
    #[serde(flatten)]
    data: Data<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Data<'a> {
    Items(&'a [Value]),
    Operations(&'a [Value]),
}

impl Batch {
    fn encode(&self, start: usize, rows: &[Value], out: &mut Vec<u8>) -> Result<()> {
        let end = start + rows.len();
        let (kind, data) = match self.base_revision {
            Some(_) => ("collection_delta", Data::Operations(rows)),
            None => ("collection_bootstrap", Data::Items(rows)),
        };
        let frame = Frame {
            version: self.version,
            r#type: kind,
            payload: Payload {
                collection: &self.collection,
                revision: self.revision,
                base_revision: self.base_revision,
                cursor: start,
                next_cursor: end,
                done: end == self.total,
                data,
            },
        };
        // A literal tab cannot occur in compact JSON. Keep one response line per request.
        let checkpoint = out.len();
        if !out.is_empty() {
            out.push(b'\t');
        }
        let before = out.len();
        serde_json::to_writer(&mut *out, &frame)?;
        if out.len() - before > FRAME_LIMIT {
            if rows.len() < 2 {
                return Err("terminal collection row exceeds frame limit".into());
            }
            // Split only when the actual encoded envelope overflows.
            out.truncate(checkpoint);
            let mid = rows.len() / 2;
            self.encode(start, &rows[..mid], out)?;
            self.encode(start + mid, &rows[mid..], out)?;
        }
        Ok(())
    }
}

pub(super) fn render(input: &str) -> Result<Vec<u8>> {
    render_batch(serde_json::from_str(input)?, input.len())
}

pub(super) fn event_delta(version: u64, revision: u64, rows: Vec<Value>) -> Result<Vec<u8>> {
    render_batch(
        Batch {
            version,
            collection: "events".into(),
            revision: revision.checked_add(1).ok_or("revision overflow")?,
            base_revision: Some(revision),
            offset: 0,
            total: rows.len(),
            rows,
        },
        0,
    )
}

fn render_batch(mut batch: Batch, size_hint: usize) -> Result<Vec<u8>> {
    if batch.offset > batch.total
        || batch.rows.len() > batch.total - batch.offset
        || (batch.rows.is_empty() && batch.total != 0)
        || !matches!(
            batch.collection.as_str(),
            "events" | "agents" | "vulnerabilities"
        )
    {
        return Err("invalid terminal collection batch".into());
    }
    for row in &mut batch.rows {
        if !row.is_object() {
            return Err("invalid terminal collection row".into());
        }
        *row = copy(row, None, 0);
    }
    let mut out = Vec::with_capacity(size_hint + 256);
    batch.encode(batch.offset, &batch.rows, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn batch(offset: usize, total: usize, rows: Value) -> Value {
        json!({"version":3,"collection":"events","revision":2,"offset":offset,"total":total,"rows":rows})
    }

    #[test]
    fn state_digest_tracks_displayed_values_only() -> Result<()> {
        let render = |revision, usage: Value| -> Result<(Value, String)> {
            let input = json!([3,revision,{
                "usage":usage,"targets":[],"messages":[{
                    "id":"雪".repeat(70),"level":"i".repeat(40),"text":"\u{1b}[31mhello"
                }]
            }]);
            let raw = state_frame(&input.to_string())?;
            let (frame, hash) = std::str::from_utf8(&raw)?.split_once('\t').unwrap();
            Ok((serde_json::from_str(frame)?, hash.to_owned()))
        };
        let (first, digest) = render(1, json!({"a":1,"b":2}))?;
        let (second, reordered) = render(2, json!({"b":2,"a":1}))?;
        assert_eq!(digest, reordered);
        assert_ne!(digest, render(2, json!({"a":2,"b":2}))?.1);
        assert_eq!(first["payload"]["revision"], 1);
        assert_eq!(second["payload"]["revision"], 2);
        assert_eq!(
            first["payload"]["state"]["messages"][0],
            json!({"id":"雪".repeat(64),"level":"i".repeat(32),"text":"hello"})
        );
        Ok(())
    }

    #[test]
    fn unicode_state_frame_keeps_usage_and_stays_within_control_limit() -> Result<()> {
        let mut usage = json!({"total_tokens":720400,"cost":20.0});
        for n in 0..20 {
            usage[format!("model-{n}")] = json!("🔒".repeat(10_000));
        }
        let source = json!({
            "usage":usage,"instruction":"🔒".repeat(10_000),"error":"失".repeat(10_000),
            "caido_url":"道".repeat(10_000),"targets":vec!["界".repeat(500);16],
            "messages":vec![json!({"text":"警".repeat(10_000)});10]
        });
        let raw = state_frame(&json!([3, 1, source]).to_string())?;
        let (frame, _) = std::str::from_utf8(&raw)?.split_once('\t').unwrap();
        assert!(frame.len() <= 64 * 1024 && frame.contains("🔒"));
        let value: Value = serde_json::from_str(frame)?;
        let state = &value["payload"]["state"];
        assert_eq!(state["projection_truncated"], true);
        assert_eq!(state["usage"], json!({"total_tokens":720400,"cost":20.0}));
        Ok(())
    }

    #[test]
    fn empty_bootstrap_completes_and_omits_delta_fields() -> Result<()> {
        let frame: Value = serde_json::from_slice(&render(&batch(0, 0, json!([])).to_string())?)?;
        assert_eq!(
            frame,
            json!({"version":3,"type":"collection_bootstrap","payload":{
                "collection":"events","revision":2,"cursor":0,"next_cursor":0,"done":true,"items":[]
            }})
        );
        Ok(())
    }

    #[test]
    fn delta_keeps_revision_and_escapes_controls_without_breaking_framing() -> Result<()> {
        let mut request = batch(
            7,
            10,
            json!([{"op":"upsert","item":{"id":"a","text":"雪\t\n\u{1b}[31mred\u{9b}"}}]),
        );
        request["base_revision"] = json!(1);
        let raw = render(&request.to_string())?;
        assert!(!raw.contains(&b'\t') && !raw.contains(&b'\n'));
        let frame: Value = serde_json::from_slice(&raw)?;
        assert_eq!(frame["type"], "collection_delta");
        assert_eq!(
            frame["payload"],
            json!({"collection":"events","revision":2,"base_revision":1,
            "cursor":7,"next_cursor":8,"done":false,"operations":[{"op":"upsert","item":{"id":"a","text":"雪\t\nred"}}]})
        );
        Ok(())
    }

    #[test]
    fn bootstrap_over_64_mib_has_contiguous_bounded_frames() -> Result<()> {
        let row = json!({"content":"x".repeat(1024*1024)});
        let mut cursor = 0;
        let mut count = 0;
        while cursor < 65 {
            let n = 4.min(65 - cursor);
            let request = batch(cursor, 65, Value::Array(vec![row.clone(); n]));
            let raw = render(&request.to_string())?;
            for frame in raw.split(|&b| b == b'\t') {
                count += 1;
                assert!(frame.len() <= FRAME_LIMIT);
                let message: Value = serde_json::from_slice(frame)?;
                let payload = &message["payload"];
                assert_eq!(payload["cursor"], cursor);
                let rows = payload["items"].as_array().unwrap();
                assert!(!rows.is_empty() && rows.iter().all(|v| v == &row));
                cursor += rows.len();
                assert_eq!(payload["next_cursor"], cursor);
                assert_eq!(payload["done"], cursor == 65);
            }
        }
        assert!(count > 16);
        assert_eq!(cursor, 65);
        Ok(())
    }

    #[test]
    fn rejects_invalid_ranges_and_oversize_rows() {
        for input in [
            batch(1, 0, json!([])),
            batch(0, 1, json!([])),
            batch(0, 1, json!([{}, {}])),
            batch(0, 1, json!([null])),
            batch(0, 1, json!([{"text":"雪".repeat(FRAME_LIMIT/3)}])),
        ] {
            assert!(render(&input.to_string()).is_err());
        }
    }
}
