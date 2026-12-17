//! Stateless change plans. The caller commits the returned index only after delivery.
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

type Index = Vec<(String, String)>;

#[derive(Serialize, Debug, PartialEq)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Change {
    Upsert { item: usize },
    Delete { id: String },
}
use Change::{Delete, Upsert};

fn response(index: impl Serialize, bootstrap: bool, changes: Vec<Change>) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&index)?;
    bytes.push(b'\t');
    serde_json::to_writer(&mut bytes, &(bootstrap, changes))?;
    Ok(bytes)
}

// Hash projected rows in bounded batches. Keep placeholders so positions still
// refer to the original Python list. Canonicalize nested objects before hashing.
fn index(rows: Vec<Value>) -> Result<Vec<u8>> {
    let mut entries = Index::new();
    for mut row in rows {
        row.sort_all_objects();
        let id = row["id"].as_str().unwrap_or_default();
        let mut digest = Sha256::new();
        serde_json::to_writer(&mut digest, &row)?;
        entries.push((id.to_owned(), format!("{:x}", digest.finalize())));
    }
    Ok(serde_json::to_vec(&entries)?)
}

// Serialize before canonicalizing keys for the digest. This preserves wire order.
pub(super) fn batch(input: &str) -> Result<Vec<u8>> {
    let (name, offset, rows): (&str, usize, Value) = serde_json::from_str(input)?;
    let Value::Array(mut rows) = (match name {
        "agents" => super::dispatch("agents", rows)?,
        "vulnerabilities" => super::dispatch("items", rows)?,
        _ => return Err("invalid snapshot collection".into()),
    }) else {
        return Err("expected snapshot rows".into());
    };
    if name == "vulnerabilities" {
        for (i, row) in rows.iter_mut().enumerate() {
            if row["id"].as_str().unwrap_or_default().is_empty() {
                let position = offset.checked_add(i).ok_or("snapshot position overflow")?;
                row["id"] = Value::String(format!("vulnerability-{position}"));
            }
        }
    }
    let mut output = serde_json::to_vec(&rows)?;
    output.push(b'\t');
    output.extend(index(rows)?);
    Ok(output)
}

pub(super) fn snapshot(input: &str) -> Result<Vec<u8>> {
    let (previous, batches): (Option<Index>, Vec<Index>) = serde_json::from_str(input)?;
    let mut current = Index::new();
    let mut positions = Vec::new();
    let mut slots = HashMap::new();
    for (i, (id, hash)) in batches.into_iter().flatten().enumerate() {
        if id.is_empty() {
            continue;
        }
        // The last value for an identity wins without changing its first position.
        let slot = *slots.entry(id.clone()).or_insert(current.len());
        if slot == current.len() {
            current.push((id, hash));
            positions.push(i);
        } else {
            current[slot].1 = hash;
            positions[slot] = i;
        }
    }
    let old = previous.as_deref().unwrap_or_default();
    let lookup: HashMap<_, _> = old.iter().map(|(id, hash)| (id, hash)).collect();
    // Deletes preserve relative order and upserts append new IDs. Any other
    // ordering requires a replacement snapshot.
    let expected = old
        .iter()
        .filter(|(id, _)| slots.contains_key(id))
        .chain(current.iter().filter(|(id, _)| !lookup.contains_key(id)));
    let bootstrap = previous.is_none() || !expected.map(|v| &v.0).eq(current.iter().map(|v| &v.0));
    let mut changes = Vec::new();
    if !bootstrap {
        for (id, _) in old {
            if !slots.contains_key(id) {
                changes.push(Delete { id: id.clone() });
            }
        }
    }
    for ((id, hash), item) in current.iter().zip(positions) {
        if bootstrap || lookup.get(id) != Some(&hash) {
            changes.push(Upsert { item });
        }
    }
    response(current, bootstrap, changes)
}

// Borrow unescaped IDs directly from the input rather than allocating one
// string for each of the 5,000 events on every update.
#[derive(Deserialize, Serialize, Hash, PartialEq, Eq, Clone)]
struct Id<'a>(#[serde(borrow)] Cow<'a, str>);

fn event_plan<'a>(
    order: &mut Vec<Id<'a>>,
    ids: impl ExactSizeIterator<Item = Option<&'a str>>,
    limit: usize,
) -> Vec<Change> {
    // Searching the ordered slice once costs less than building a full set.
    let mut seen = (ids.len() > 1).then(|| order.iter().cloned().collect::<HashSet<_>>());
    let mut changes = Vec::new();
    for (item, id) in ids.enumerate() {
        let Some(id) = id.filter(|id| !id.is_empty()) else {
            continue;
        };
        let id = Id(Cow::Borrowed(id));
        let new = match &mut seen {
            Some(set) => set.insert(id.clone()),
            None => !order.contains(&id),
        };
        if new {
            order.push(id);
        }
        changes.push(Upsert { item });
    }
    let excess = order.len().saturating_sub(limit);
    changes.extend(order.drain(..excess).map(|id| Delete {
        id: id.0.into_owned(),
    }));
    changes
}

pub(super) fn events(input: &str) -> Result<Vec<u8>> {
    let (previous, ids, limit): (Option<Vec<Id>>, Vec<Value>, usize) = serde_json::from_str(input)?;
    let bootstrap = previous.is_none();
    let mut order = previous.unwrap_or_default();
    let changes = event_plan(&mut order, ids.iter().map(Value::as_str), limit);
    if bootstrap && changes.iter().any(|op| matches!(op, Delete { .. })) {
        return Err("event snapshot exceeds terminal history limit".into());
    }
    response(order, bootstrap, changes)
}

// A single changed event can be projected, compared and framed in one request.
// Larger updates still use the bounded batch protocol.
pub(super) fn single_event(input: &str) -> Result<Vec<u8>> {
    let (mut order, row, limit, version, revision): (Vec<Id>, Value, usize, u64, u64) =
        serde_json::from_str(input)?;
    if !row.is_object() {
        return Err("expected event object".into());
    }
    let row = super::item(&row)?;
    let changes = event_plan(&mut order, std::iter::once(row["id"].as_str()), limit);
    let mut output = serde_json::to_vec(&order)?;
    if !changes.is_empty() {
        let mut ops = Vec::new();
        for change in changes {
            ops.push(match change {
                Upsert { .. } => serde_json::json!({"op":"upsert","item":row}),
                Delete { id } => serde_json::json!({"op":"delete","id":id}),
            });
        }
        output.push(b'\t');
        output.extend(super::frames::event_delta(version, revision, ops)?);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn index(input: &str) -> Result<Vec<u8>> {
        super::index(serde_json::from_str(input)?)
    }

    #[test]
    fn finding_ids_use_absolute_offsets_and_the_projected_content() -> Result<()> {
        let rows = json!([{},{"id":""},{"id":9},{"id":"saved","title":"a\u{1b}[31mb"}]);
        let (projected, entries) = read(batch(&json!(["vulnerabilities", 37, rows]).to_string())?)?;
        assert_eq!(
            projected,
            json!([
                {"id":"vulnerability-37"},{"id":"vulnerability-38"},{"id":"vulnerability-39"},
                {"id":"saved","title":"ab"}
            ])
        );
        assert_eq!(
            serde_json::to_vec(&entries)?,
            index(&projected.to_string())?
        );
        assert!(batch(r#"["events",0,[]]"#).is_err());
        Ok(())
    }

    fn read(raw: Vec<u8>) -> Result<(Value, Value)> {
        let (index, plan) = std::str::from_utf8(&raw)?.split_once('\t').unwrap();
        Ok((serde_json::from_str(index)?, serde_json::from_str(plan)?))
    }

    #[test]
    fn single_event_matches_batch_projection_and_eviction() -> Result<()> {
        let previous = json!(["first", "quoted\"id"]);
        for id in ["quoted\"id", "new"] {
            let row = json!({"id":id, "data":{"text":"雪\t\n\u{1b}[31mred\u{1b}[0m"}});
            let (ids, frame) = read(single_event(&json!([previous, row, 2, 3, 7]).to_string())?)?;
            let (batch_ids, _) = read(events(&json!([previous, [id], 2]).to_string())?)?;
            assert_eq!(ids, batch_ids);
            let projected = crate::projection::item(&row)?;
            let mut ops = vec![json!({"op":"upsert","item":projected})];
            if id == "new" {
                ops.push(json!({"op":"delete","id":"first"}));
            }
            assert_eq!(
                frame,
                json!({"version":3,"type":"collection_delta","payload":{
                    "collection":"events","base_revision":7,"revision":8,"cursor":0,
                    "next_cursor":ops.len(),"done":true,"operations":ops
                }})
            );
        }
        assert_eq!(single_event(r#"[["a"],{},2,3,7]"#)?, br#"["a"]"#);
        assert!(single_event(r#"[[],null,2,3,7]"#).is_err());
        Ok(())
    }

    #[test]
    fn events_keep_order_across_updates_and_evict_oldest() -> Result<()> {
        let (ids, bootstrap) = read(events(r#"[null,["a",null,"",42,"b"],2]"#)?)?;
        assert_eq!(ids, json!(["a", "b"]));
        assert_eq!(
            bootstrap,
            json!([true,[{"op":"upsert","item":0},{"op":"upsert","item":4}]])
        );
        let (ids, delta) = read(events(&json!([ids, ["b", "c"], 2]).to_string())?)?;
        assert_eq!(ids, json!(["b", "c"]));
        assert_eq!(
            delta,
            json!([false,[{"op":"upsert","item":0},{"op":"upsert","item":1},{"op":"delete","id":"a"}]])
        );
        assert!(events(r#"[null,["a","b"],1]"#).is_err());
        Ok(())
    }

    #[test]
    fn empty_bootstrap_and_idle_have_distinct_plans() -> Result<()> {
        for (prev, expected) in [(Value::Null, true), (json!([]), false)] {
            let plan = json!([expected, []]);
            assert_eq!(read(events(&json!([prev, [], 5000]).to_string())?)?.1, plan);
            assert_eq!(read(snapshot(&json!([prev, []]).to_string())?)?.1, plan);
        }
        Ok(())
    }

    #[test]
    fn agent_delete_update_append_and_reorder() -> Result<()> {
        let (first, plan) = read(snapshot(r#"[null,[[["a","1"],["b","2"]]]]"#)?)?;
        assert_eq!(
            plan,
            json!([true,[{"op":"upsert","item":0},{"op":"upsert","item":1}]])
        );
        let (second, delta) = read(snapshot(
            &json!([first, [[["b", "3"]], [["c", "4"]]]]).to_string(),
        )?)?;
        assert_eq!(
            delta,
            json!([false,[{"op":"delete","id":"a"},{"op":"upsert","item":0},{"op":"upsert","item":1}]])
        );
        let (_, reordered) = read(snapshot(
            &json!([second, [[["c", "4"], ["b", "3"]]]]).to_string(),
        )?)?;
        assert_eq!(reordered, plan);
        Ok(())
    }

    #[test]
    fn fingerprints_ignore_key_order_and_retain_no_content() -> Result<()> {
        let first = index(r#"[{"id":"a","data":{"x":"private","y":2}}]"#)?;
        assert!(!std::str::from_utf8(&first)?.contains("private"));
        assert_eq!(
            first,
            index(r#"[{"data":{"y":2,"x":"private"},"id":"a"}]"#)?
        );
        assert_ne!(
            first,
            index(r#"[{"id":"a","data":{"x":"changed","y":2}}]"#)?
        );
        let entries: Value = serde_json::from_slice(&first)?;
        let (_, plan) = read(snapshot(&json!([entries, [entries]]).to_string())?)?;
        assert_eq!(plan, json!([false, []]));
        Ok(())
    }

    #[test]
    fn missing_and_duplicate_ids_preserve_source_positions() -> Result<()> {
        let entries: Value = serde_json::from_slice(&index(
            r#"[{},{"id":7},{"id":"a"},{"id":"b"},{"id":"a","x":2}]"#,
        )?)?;
        let (_, plan) = read(snapshot(&json!([null, [entries]]).to_string())?)?;
        assert_eq!(
            plan,
            json!([true,[{"op":"upsert","item":4},{"op":"upsert","item":3}]])
        );
        Ok(())
    }
}
