//! Evidence for the human approval gate only. Never copy a captured header
//! value into the warning. Check the entire outgoing text even when the
//! preview is truncated and approval must be denied.
use super::*;
use pyo3::types::{PyBytes, PySlice};

const LIMIT: usize = 64 * 1024;

fn carried(value: &str, outgoing: &str) -> bool {
    value.split(';').any(|part| {
        // Python str.split also treats the four ASCII separators as whitespace.
        let whitespace = |c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}');
        let token = part.split_once('=').map_or(part, |(_, v)| v);
        token
            .rsplit(whitespace)
            .find(|s| !s.is_empty())
            .is_some_and(|v| {
                v.chars().take(8).count() == 8 && outgoing.contains(v.trim_matches('"'))
            })
    })
}

fn host(value: &Obj<'_>) -> PyResult<String> {
    if value.is_truthy()? {
        value.str()?.call_method0("lower")?.extract()
    } else {
        Ok(String::new())
    }
}

#[pyfunction(pass_module,signature=(*,fields,header_names,captured_headers,captured_host,destination_host,outgoing))]
fn disclosure_review<'p>(
    m: &Module<'p>,
    fields: &Obj<'p>,
    header_names: &Obj<'p>,
    captured_headers: &Obj<'p>,
    captured_host: &Obj<'p>,
    destination_host: &Obj<'p>,
    outgoing: &Bound<'p, PyBytes>,
) -> PyResult<Bound<'p, PyDict>> {
    let py = m.py();
    let body = fields.get_item("body")?;
    let review = PyDict::new(py);
    review.set_item("method", fields.get_item("method")?.call_method0("upper")?)?;
    review.set_item("url", fields.get_item("url")?)?;
    review.set_item(
        "header_names",
        py.import("builtins")?
            .call_method1("list", (header_names,))?,
    )?;
    review.set_item(
        "body",
        body.get_item(PySlice::new(py, 0, LIMIT as isize, 1))?,
    )?;
    review.set_item("body_truncated", body.len()? > LIMIT)?;
    let source = host(captured_host)?;
    let destination = host(destination_host)?;
    if source.is_empty() || source == destination {
        return Ok(review);
    }
    let text = String::from_utf8_lossy(outgoing.as_bytes());
    let pattern = m.getattr("_credential_header")?;
    let affected = PyList::empty(py);
    for item in captured_headers.call_method0("items")?.try_iter()? {
        let pair = item?;
        let name = pair.get_item(0)?;
        if pattern.call_method1("search", (&name,))?.is_truthy()?
            && carried(&pair.get_item(1)?.extract::<String>()?, &text)
        {
            affected.append(name)?;
        }
    }
    if !affected.is_empty() {
        let warning = PyDict::new(py);
        warning.set_item("headers", affected)?;
        warning.set_item("captured_from", source)?;
        warning.set_item("sent_to", destination)?;
        review.set_item("captured_credentials_sent_to_another_host", warning)?;
    }
    Ok(review)
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    let re = m.py().import("re")?;
    m.add(
        "_credential_header",
        re.call_method1(
            "compile",
            (
                "authorization|cookie|token|api[-_]?key|secret|session",
                re.getattr("IGNORECASE")?,
            ),
        )?,
    )?;
    m.add_function(wrap_pyfunction!(disclosure_review, m)?)
}

#[test]
fn header_comparison_uses_character_length_and_all_cookie_values() {
    assert!(carried(
        "x=short; y=\"fixture-value\"",
        "body: fixture-value"
    ));
    assert!(carried("Bearer sample-token", "sample-token"));
    assert!(carried("Bearer\u{1c}sample-token  ", "sample-token"));
    assert!(!carried("x=日月火水木金土", "日月火水木金土"));
    assert!(!carried("x=short; y=fixture-value", "short"));
}

#[test]
fn warning_excludes_header_values_and_checks_beyond_preview() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "approval_test")?;
        register(&m)?;
        let fields = PyDict::new(py);
        fields.set_item("url", "https://example.invalid/")?;
        fields.set_item("method", "post")?;
        let headers = PyDict::new(py);
        headers.set_item("X-API-Key", "fixture-value")?;
        headers.set_item("Other", "fixture-value")?;
        let source = "FIRST.invalid".into_pyobject(py)?;
        for (size, destination, warning) in [
            (LIMIT, "first.invalid", false),
            (LIMIT + 1, "second.invalid", true),
        ] {
            let body = "🌿".repeat(size);
            fields.set_item("body", &body)?;
            let bytes = format!("{body}fixture-value");
            let result = disclosure_review(
                &m,
                &fields,
                &headers,
                &headers,
                &source,
                destination.into_pyobject(py)?.as_any(),
                &PyBytes::new(py, bytes.as_bytes()),
            )?;
            assert_eq!(result.as_any().get_item("body")?.len()?, LIMIT);
            assert_eq!(
                result.as_any().get_item("body_truncated")?.is_truthy()?,
                size > LIMIT
            );
            assert!(!result.repr()?.to_string().contains("fixture-value"));
            let alert = result.get_item("captured_credentials_sent_to_another_host")?;
            assert_eq!(alert.is_some(), warning);
            if let Some(alert) = alert {
                assert!(alert.get_item("headers")?.eq(["X-API-Key"])?);
                assert!(alert.get_item("captured_from")?.eq("first.invalid")?);
                assert!(alert.get_item("sent_to")?.eq(destination)?);
            }
        }
        Ok(())
    })
}
