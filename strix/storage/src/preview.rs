//! Truncate at UTF-8 boundaries and reserve space for the largest notice.
use super::*;
use pyo3::exceptions::PyValueError;

const NOTICE: &str = "[... {lines} lines ({bytes} bytes) truncated ...]";
type Parts<'a> = (&'a str, &'a str, usize, usize);

fn parts(text: &str, lines: usize, max_lines: i64, max_bytes: i64, overhead: usize) -> Parts<'_> {
    let half = (max_bytes.saturating_sub(overhead as i64).saturating_sub(4) / 2).max(1) as usize;
    let head_lines = (max_lines / 2).max(1) as usize;
    let tail_lines = max_lines.saturating_sub(head_lines as i64).max(0) as usize;
    // The original slice starts at lines - tail_lines. A negative
    // start counts back from the end when only the byte cap was hit.
    let tail_lines = if tail_lines > lines {
        tail_lines - lines
    } else {
        tail_lines
    };
    let head_end = text
        .match_indices('\n')
        .nth(head_lines - 1)
        .map_or(text.len(), |(pos, _)| pos);
    let tail_start = if tail_lines == 0 {
        text.len()
    } else {
        text.rmatch_indices('\n')
            .nth(tail_lines - 1)
            .map_or(0, |(pos, _)| pos + 1)
    };
    let mut end = head_end.min(half);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut start = tail_start.max(text.len().saturating_sub(half));
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let head = &text[..end];
    let tail = &text[start..];
    let kept = head.split('\n').count()
        + if tail.is_empty() {
            0
        } else {
            tail.split('\n').count()
        };
    (
        head,
        tail,
        lines.saturating_sub(kept),
        text.len().saturating_sub(head.len() + tail.len()),
    )
}

#[pyfunction(signature=(text,max_lines,max_bytes,*,notice_templates=None,sample_path=""))]
fn head_tail<'a>(
    py: Python<'_>,
    text: &'a str,
    max_lines: i64,
    max_bytes: i64,
    notice_templates: Option<Vec<String>>,
    sample_path: &str,
) -> PyResult<Option<Parts<'a>>> {
    let lines = text.split('\n').count();
    if lines as i64 <= max_lines && text.len() as i64 <= max_bytes {
        return Ok(None);
    }
    let kwargs = PyDict::new(py);
    kwargs.set_item("lines", lines)?;
    kwargs.set_item("bytes", text.len())?;
    kwargs.set_item("path", sample_path)?;
    let templates = notice_templates.unwrap_or_else(|| vec![NOTICE.to_string()]);
    let mut longest = None;
    for template in templates {
        let notice = PyString::new(py, &template).call_method("format", (), Some(&kwargs))?;
        longest = longest.max(Some(notice.extract::<String>()?.len()));
    }
    let overhead = longest.ok_or_else(|| PyValueError::new_err("no notice template"))?;
    Ok(Some(parts(text, lines, max_lines, max_bytes, overhead)))
}

#[pyfunction]
fn join_preview(head: &str, tail: &str, notice: &str) -> String {
    if tail.is_empty() {
        format!("{head}\n\n{notice}")
    } else {
        format!("{head}\n\n{notice}\n\n{tail}")
    }
}

#[pyfunction(signature=(text,*,max_lines,max_bytes))]
fn bound_text(py: Python<'_>, text: &str, max_lines: i64, max_bytes: i64) -> PyResult<String> {
    match head_tail(py, text, max_lines, max_bytes, None, "")? {
        Some((head, tail, lines, bytes)) => {
            let notice = NOTICE
                .replace("{lines}", &lines.to_string())
                .replace("{bytes}", &bytes.to_string());
            Ok(join_preview(head, tail, &notice))
        }
        None => Ok(text.into()),
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("TRUNCATION_NOTICE", NOTICE)?;
    m.add_function(wrap_pyfunction!(head_tail, m)?)?;
    m.add_function(wrap_pyfunction!(bound_text, m)?)?;
    m.add_function(wrap_pyfunction!(join_preview, m)?)
}

#[test]
fn drops_only_whole_characters_and_counts_newlines() {
    let text = "ééé\nmiddle\n🦉🦉";
    let (head, tail, lines, bytes) = parts(text, 3, 2, 12, 0);
    assert_eq!((head, tail, lines, bytes), ("éé", "🦉", 1, text.len() - 8));
}

#[test]
fn negative_tail_offset_counts_back_from_the_end() {
    assert_eq!(parts("a\nb\nc", 3, 8, 100, 1).1, "c");
}
