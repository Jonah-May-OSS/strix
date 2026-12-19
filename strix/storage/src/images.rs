//! Redact images without discarding sibling text or mutating the source.
use super::*;

const REJECTED: &str = "[image rejected by the model]";
const ELIDED: &str = "[older screenshot elided to bound context memory]";
const INHERITED: &str = "[screenshot omitted from inherited context]";

fn has_type(item: &Obj<'_>, kind: &str) -> PyResult<bool> {
    let Ok(dict) = item.cast::<PyDict>() else {
        return Ok(false);
    };
    match dict.get_item("type")? {
        Some(value) => value.eq(kind),
        None => Ok(false),
    }
}

fn placeholder<'p>(py: Python<'p>, text: &str) -> PyResult<Dict<'p>> {
    let row = PyDict::new(py);
    row.set_item("type", "input_text")?;
    row.set_item("text", text)?;
    Ok(row)
}

fn redact_output<'p>(item: &Obj<'p>, text: &str) -> PyResult<Option<Dict<'p>>> {
    if !has_type(item, "function_call_output")? {
        return Ok(None);
    }
    let Some(output) = item.cast::<PyDict>()?.get_item("output")? else {
        return Ok(None);
    };
    let Ok(blocks) = output.cast::<PyList>() else {
        return Ok(None);
    };
    let mut result = None;
    for (index, block) in blocks.iter().enumerate() {
        if has_type(&block, "input_image")? {
            let copy = result.get_or_insert_with(|| blocks.get_slice(0, blocks.len()));
            copy.set_item(index, placeholder(item.py(), text)?)?;
        }
    }
    let Some(replaced) = result else {
        return Ok(None);
    };
    let row = PyDict::new(item.py());
    row.set_item("type", "function_call_output")?;
    row.set_item("call_id", item.call_method1("get", ("call_id",))?)?;
    row.set_item("output", replaced)?;
    Ok(Some(row))
}

// Walk backwards: the allowance counts outputs containing images, not blocks.
#[pyfunction(signature=(items,max_images=None))]
pub(super) fn redact_images<'p>(
    items: &Bound<'p, PyList>,
    max_images: Option<i64>,
) -> PyResult<(Bound<'p, PyList>, bool)> {
    let mut remaining = max_images.unwrap_or(0);
    let mut out = None;
    if remaining >= 0 {
        let text = if max_images.is_none() {
            REJECTED
        } else {
            ELIDED
        };
        for index in (0..items.len()).rev() {
            if let Some(row) = redact_output(&items.get_item(index)?, text)? {
                if remaining > 0 {
                    remaining -= 1;
                    continue;
                }
                let copy = out.get_or_insert_with(|| items.get_slice(0, items.len()));
                copy.set_item(index, row)?;
            }
        }
    }
    Ok(match out {
        Some(copy) => (copy, true),
        None => (items.clone(), false),
    })
}

// Avoid native recursion on deeply nested JSON. Track only the current
// ancestry so repeated references still produce independent copies.
#[pyfunction(signature=(items,*,text=INHERITED))]
fn scrub_images_from_items<'p>(
    items: &Bound<'p, PyList>,
    text: &str,
) -> PyResult<Bound<'p, PyList>> {
    use std::collections::HashSet;
    let py = items.py();
    let copy = items.get_slice(0, items.len());
    enum Work<'p> {
        Visit(Obj<'p>, Obj<'p>),
        Leave(Obj<'p>),
    }
    let mut active = HashSet::new();
    let mut stack = vec![Work::Visit(
        items.clone().into_any(),
        copy.clone().into_any(),
    )];
    while let Some(step) = stack.pop() {
        let (source, target) = match step {
            Work::Visit(s, t) => (s, t),
            Work::Leave(s) => {
                active.remove(&s.as_ptr());
                continue;
            }
        };
        if !active.insert(source.as_ptr()) {
            return Err(pyo3::exceptions::PyRecursionError::new_err(
                "cyclic session data",
            ));
        }
        stack.push(Work::Leave(source.clone()));
        let mut redact = |value: Obj<'p>| -> PyResult<Option<Obj<'p>>> {
            let child = if let Ok(row) = value.cast::<PyDict>() {
                if has_type(&value, "input_image")? {
                    return Ok(Some(placeholder(py, text)?.into_any()));
                }
                row.copy()?.into_any()
            } else if let Ok(list) = value.cast::<PyList>() {
                list.get_slice(0, list.len()).into_any()
            } else {
                return Ok(None);
            };
            stack.push(Work::Visit(value, child.clone()));
            Ok(Some(child))
        };
        if let Ok(row) = source.cast::<PyDict>() {
            for (key, value) in row.iter() {
                if let Some(child) = redact(value)? {
                    target.set_item(key, child)?;
                }
            }
        } else {
            for (index, value) in source.cast::<PyList>()?.iter().enumerate() {
                if let Some(child) = redact(value)? {
                    target.set_item(index, child)?;
                }
            }
        }
    }
    Ok(copy)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(redact_images, m)?)?;
    m.add_function(wrap_pyfunction!(scrub_images_from_items, m)?)
}

#[test]
fn redaction_keeps_text_and_the_newest_image_output() -> PyResult<()> {
    Python::attach(|py| {
        let data=py.import("json")?.call_method1("loads",(r#"[{"type":"function_call_output","call_id":"one","output":[{"type":"input_image"},{"type":"input_text","text":"ok"}]},{"type":"function_call_output","call_id":"two","output":[{"type":"input_image"}]}]"#,))?;
        let rows = data.cast::<PyList>()?;
        let (bounded, changed) = redact_images(rows, Some(1))?;
        assert!(changed);
        assert!(bounded.get_item(1)?.is(&rows.get_item(1)?));
        let first = bounded.get_item(0)?.get_item("output")?;
        assert!(first.get_item(0)?.get_item("text")?.eq(ELIDED)?);
        assert!(first.get_item(1)?.get_item("text")?.eq("ok")?);
        let scrubbed = scrub_images_from_items(rows, INHERITED)?;
        assert!(scrubbed
            .get_item(1)?
            .get_item("output")?
            .get_item(0)?
            .get_item("text")?
            .eq(INHERITED)?);
        assert!(rows
            .get_item(0)?
            .get_item("output")?
            .get_item(0)?
            .get_item("type")?
            .eq("input_image")?);
        assert!(!redact_images(rows, Some(2))?.1);
        Ok(())
    })
}
