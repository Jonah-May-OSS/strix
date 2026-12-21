//! Local Markdown document storage. Callers hold the mirror lock across
//! read-modify-write. Validation runs before any amendment is published.
use super::*;
use crate::todos::timestamp;

pub(super) const NOT_FOUND:&str="No threat model for this target on this scan. Nothing carries over from other scans, so derive one — from the code if you have it, from recon output if you do not — and share it with save_threat_model, so every agent on this scan works from one view of the trust boundaries instead of each inventing their own.";
pub(super) const AMENDMENTS_NOTE:&str="Addenda recorded by agents after the base model was written. They correct or extend it and have not been folded in yet - read them as part of the model, and prefer the later one where they conflict.";
pub(super) const SAVED:&str="Threat model shared with this scan. Subagents should call get_threat_model before they start, and treat its trust boundaries as the shared baseline.";
pub(super) const AMENDED: &str =
    "Amendment recorded. Agents calling get_threat_model will now see it alongside the base model.";

pub(super) fn failure(py: Python<'_>, error: Option<String>) -> PyResult<Dict<'_>> {
    let data = PyDict::new(py);
    data.set_item("success", false)?;
    data.set_item("error", error)?;
    Ok(data)
}
pub(super) fn success<'p>(py: Python<'p>, key: &str) -> PyResult<Dict<'p>> {
    let data = PyDict::new(py);
    data.set_item("success", true)?;
    data.set_item("target", key)?;
    Ok(data)
}

const MAX_BYTES: usize = 512 * 1024;
const MAX_AMENDMENTS: usize = 40;
const SECTIONS: [&str; 4] = [
    "overview",
    "trust boundaries",
    "attack surface",
    "severity calibration",
];

#[pyfunction(signature=(content,*,amendment=false))]
pub(super) fn validate_document(content: &str, amendment: bool) -> (String, Option<String>) {
    let body = inventory::strip(content);
    let length = body.chars().count();
    let error = if amendment {
        (length < 80).then(|| format!("Amendment is too thin ({length} chars). Say what the base model got wrong or left out, and name the endpoint, host, file, or control that makes your correction true."))
    } else if length < 400 {
        Some(format!("Threat model is too thin ({length} chars). It has to be usable by an agent seeing this target for the first time: what it is, who the actors are, where the trust boundaries sit, which inputs are attacker-controlled, and what a critical bug looks like here."))
    } else if body.len() > MAX_BYTES {
        Some("Threat model exceeds 512KB; tighten it.".into())
    } else {
        let lower = body.to_lowercase();
        let missing = SECTIONS
            .into_iter()
            .filter(|s| !lower.contains(s))
            .collect::<Vec<_>>();
        (!missing.is_empty()).then(|| format!("Threat model is missing required section(s): {}. Cover Overview, Trust Boundaries and Assumptions, Attack Surface and Attacker Stories, and Severity Calibration.", missing.join(", ")))
    };
    (body.into(), error)
}

fn amendments<'p>(row: &Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    let out = PyList::empty(row.py());
    if let Ok(items) = row.call_method1("get", ("amendments",))?.cast::<PyList>() {
        for item in items.iter().filter(|item| item.is_instance_of::<PyDict>()) {
            out.append(item)?;
        }
    }
    Ok(out)
}

pub(super) fn read<'p>(rows: &Dict<'p>, id: &str) -> PyResult<Option<(String, Bound<'p, PyList>)>> {
    let Some(row) = rows.get_item(id)? else {
        return Ok(None);
    };
    let text = row.call_method1("get", ("content",))?;
    if !text.is_instance_of::<PyString>() || !text.call_method0("strip")?.is_truthy()? {
        return Ok(None);
    }
    Ok(Some((text.extract()?, amendments(&row)?)))
}

pub(super) fn replace(
    rows: &Dict<'_>,
    id: &str,
    body: &str,
    author: Option<&str>,
) -> PyResult<usize> {
    let count = match rows.get_item(id)? {
        Some(old) if old.is_truthy()? => amendments(&old)?.len(),
        _ => 0,
    };
    let row = PyDict::new(rows.py());
    row.set_item("target", id)?;
    row.set_item("written_at", timestamp(rows.py())?)?;
    row.set_item("written_by", author)?;
    row.set_item("content", body)?;
    rows.set_item(id, row)?;
    Ok(count)
}

pub(super) fn append(
    rows: &Dict<'_>,
    id: &str,
    body: &str,
    author: Option<&str>,
) -> PyResult<(usize, Option<String>)> {
    let py = rows.py();
    let absent=(0,Some("No threat model exists for this target yet, so there is nothing to amend. Derive the base model and call save_threat_model instead.".into()));
    let Some(row) = rows.get_item(id)? else {
        return Ok(absent);
    };
    if !row
        .call_method1("get", ("content", ""))?
        .str()?
        .call_method0("strip")?
        .is_truthy()?
    {
        return Ok(absent);
    }
    let changes = amendments(&row)?;
    let n = changes.len();
    if n >= MAX_AMENDMENTS {
        return Ok((n,Some(format!("This model already carries {n} amendments. Fold them into the base model with save_threat_model before adding more."))));
    }
    let entry = PyDict::new(py);
    entry.set_item("at", timestamp(py)?)?;
    entry.set_item("by", author)?;
    entry.set_item("content", body)?;
    changes.append(entry)?;
    let candidate = row.cast::<PyDict>()?.copy()?;
    candidate.set_item("amendments", &changes)?;
    // Match the on-disk JSON size policy, including separators and escapes.
    let options = PyDict::new(py);
    options.set_item("ensure_ascii", false)?;
    let encoded = py
        .import("json")?
        .call_method("dumps", (candidate,), Some(&options))?;
    if encoded.call_method0("encode")?.len()? > MAX_BYTES {
        return Ok((
            n,
            Some("Threat model with this amendment exceeds 512KB; tighten it.".into()),
        ));
    }
    row.set_item("amendments", changes)?;
    Ok((n + 1, None))
}

#[test]
fn rejected_changes_do_not_modify_the_document() -> PyResult<()> {
    Python::attach(|py| {
        let rows = PyDict::new(py);
        assert!(append(&rows, "doc", "change", None)?.1.is_some());
        replace(&rows, "doc", "body", None)?;
        assert!(append(&rows, "doc", &"é".repeat(MAX_BYTES / 2), None)?
            .1
            .is_some());
        assert!(read(&rows, "doc")?.unwrap().1.is_empty());
        for i in 1..=MAX_AMENDMENTS {
            assert_eq!(append(&rows, "doc", "update", None)?, (i, None));
        }
        assert!(append(&rows, "doc", "extra", None)?.1.is_some());
        assert_eq!(replace(&rows, "doc", "revised", None)?, MAX_AMENDMENTS);
        assert!(read(&rows, "doc")?.unwrap().1.is_empty());
        Ok(())
    })
}
