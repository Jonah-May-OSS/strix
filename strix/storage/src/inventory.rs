//! Approval evidence is limited to complete, issued identifiers. Attribute
//! values are sanitized before persistence and excluded from evidence entirely.
use super::*;
use pyo3::exceptions::PyOSError;

pub(super) fn strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
}

pub(super) fn valid(id: &str, source: &str) -> bool {
    (3..=200).contains(&id.chars().count())
        && (source != "agent" || id.bytes().any(|c| c.is_ascii_digit() || c == b'@'))
}

// Python regex word boundaries follow the interpreter's Unicode tables.
// Rust's Alphabetic property additionally includes some combining marks.
fn word(py: Python<'_>, ch: Option<char>) -> PyResult<bool> {
    match ch {
        None => Ok(false),
        Some('_' | '@' | '-') => Ok(true),
        Some(c) if c.is_ascii() => Ok(c.is_ascii_alphanumeric()),
        Some(c) => PyString::new(py, &c.to_string())
            .call_method0("isalnum")?
            .is_truthy(),
    }
}

fn whole(py: Python<'_>, text: &str, id: &str) -> PyResult<bool> {
    let Some(first) = id.chars().next() else {
        return Ok(false);
    };
    let mut offset = 0;
    while let Some(pos) = text[offset..].find(id) {
        let start = offset + pos;
        let left = text[..start].chars().next_back();
        if left != Some('.')
            && !word(py, left)?
            && !word(py, text[start + id.len()..].chars().next())?
        {
            return Ok(true);
        }
        // A valid occurrence can overlap a rejected one.
        offset = start + first.len_utf8();
    }
    Ok(false)
}

pub(super) fn matches<'p>(items: &Bound<'p, PyList>, text: &str) -> PyResult<Bound<'p, PyList>> {
    let found = PyList::empty(items.py());
    for pair in items.iter() {
        let id = pair.get_item(0)?.extract::<String>()?;
        if !whole(items.py(), text, &id)? {
            continue;
        }
        let entry = pair.get_item(1)?;
        let row = PyDict::new(items.py());
        row.set_item("identifier", id)?;
        for key in ["kind", "source"] {
            row.set_item(key, entry.get_item(key)?)?;
        }
        found.append(row)?;
        if found.len() == 20 {
            break;
        }
    }
    Ok(found)
}

pub(super) fn entry<'p>(
    py: Python<'p>,
    kind: &str,
    source: &str,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
    details: &Obj<'p>,
) -> PyResult<Dict<'p>> {
    let row = PyDict::new(py);
    let kind = strip(kind);
    row.set_item("kind", if kind.is_empty() { "object" } else { kind })?;
    row.set_item("source", source)?;
    row.set_item("agent_id", agent_id)?;
    row.set_item("agent_name", agent_name)?;
    row.set_item(
        "details",
        py.import("strix.report.writer")?
            .call_method1("clean_object_details", (details,))?,
    )?;
    row.set_item("created_at", todos::timestamp(py)?)?;
    Ok(row)
}

pub(super) fn export(path: &Path, id: &str, row: &Dict<'_>, logger: &Obj<'_>) -> PyResult<()> {
    let py = row.py();
    let parent = path.parent().unwrap_or(path);
    let csv = parent.parent().unwrap_or(parent).join("test_objects.csv");
    if let Err(err) = py
        .import("strix.report.writer")?
        .call_method1("append_object_csv", (&csv, id, row))
    {
        if !err.is_instance_of::<PyOSError>(py) {
            return Err(err);
        }
        let opts = PyDict::new(py);
        opts.set_item("exc_info", err.value(py))?;
        logger.call_method(
            "exception",
            ("test objects export to %s failed", csv),
            Some(&opts),
        )?;
    }
    Ok(())
}

#[test]
fn identifiers_are_exact_and_provenance_matters() {
    assert!(!valid("role", "agent"));
    assert!(!valid("row١", "agent"));
    assert!(valid("role", "provisioned"));
    assert!(valid("row1", "agent"));
    Python::attach(|py| {
        for text in ["x.row1", "@row1", "row1-x", "érow1", "row1_", "row12"] {
            assert!(!whole(py, text, "row1").unwrap());
        }
        assert!(whole(py, "x.row1 /row1.", "row1").unwrap());
        assert!(whole(py, "x1 1 1", "1 1").unwrap());
        assert!(whole(py, "\u{345}row1", "row1").unwrap());
    });
}
