//! Plain text projection for measuring stored messages. Do not include
//! image data or reasoning records in the text.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyString},
};
type Obj<'p> = Bound<'p, PyAny>;

const OUTPUT_LIMIT: usize = 2000;

#[pyfunction]
fn is_context_overflow(exc: &Obj<'_>) -> PyResult<bool> {
    // Keep imports lazy. A throttling message takes priority over ambiguous
    // references to tokens or input length in an untyped bad request.
    let errors = exc.py().import("litellm.exceptions")?;
    if exc.is_instance(&errors.getattr("ContextWindowExceededError")?)? {
        return Ok(true);
    }
    if !exc.is_instance(&errors.getattr("BadRequestError")?)? {
        return Ok(false);
    }
    let message = exc.str()?.to_string().to_lowercase();
    let excluded = [
        "rate limit",
        "too many requests",
        "throttling",
        "service unavailable",
        "quota",
    ];
    let markers = [
        "context length",
        "context window",
        "context_length_exceeded",
        "prompt is too long",
        "input is too long",
        "input length",
        "maximum prompt length",
        "reduce the length of the messages",
        "too many tokens",
        "token limit exceeded",
        "request entity too large",
    ];
    Ok(!excluded.iter().any(|term| message.contains(term))
        && markers.iter().any(|term| message.contains(term)))
}

#[pyfunction]
fn _content_text(content: &Obj<'_>) -> PyResult<String> {
    if content.is_instance_of::<PyString>() {
        return content.extract();
    }
    let Ok(blocks) = content.cast::<PyList>() else {
        return Ok(String::new());
    };
    let mut parts = vec![];
    for block in blocks.iter() {
        let Ok(row) = block.cast::<PyDict>() else {
            continue;
        };
        if let Some(text) = row
            .get_item("text")?
            .filter(|v| v.is_instance_of::<PyString>())
        {
            parts.push(text.extract::<String>()?);
        } else if let Some(kind) = row.get_item("type")? {
            if kind.eq("input_image")? || kind.eq("image_url")? || kind.eq("output_image")? {
                parts.push("[image]".to_owned());
            }
        }
    }
    Ok(parts.join("\n"))
}

fn bounded(mut text: String) -> String {
    if let Some((boundary, _)) = text.char_indices().nth(OUTPUT_LIMIT) {
        text.truncate(boundary);
        text.push_str("\n[truncated]");
    }
    text
}

#[pyfunction]
fn _serialize_item(item: &Obj<'_>) -> PyResult<String> {
    let Ok(row) = item.cast::<PyDict>() else {
        return item.str()?.extract();
    };
    let kind = row.call_method1("get", ("type",))?;
    if kind.eq("function_call")? {
        let args = row
            .call_method1("get", ("arguments", ""))?
            .str()?
            .extract()?;
        return Ok(format!(
            "[tool_call {}] {}",
            row.call_method1("get", ("name", "?"))?,
            bounded(args)
        ));
    }
    if kind.eq("function_call_output")? {
        let output = row.call_method1("get", ("output",))?;
        return Ok(format!(
            "[tool_result] {}",
            bounded(_content_text(&output)?)
        ));
    }
    if !kind.eq("reasoning")? {
        let role = row.call_method1("get", ("role",))?;
        if role.is_truthy()? || kind.eq("message")? {
            let who = if role.is_truthy()? {
                role.str()?.to_string()
            } else {
                "assistant".into()
            };
            let content = _content_text(&row.call_method1("get", ("content",))?)?;
            return Ok(format!("[{who}] {content}")
                .trim_end_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
                .into());
        }
    }
    Ok(String::new())
}

#[pyfunction]
fn _serialize_items(items: &Obj<'_>) -> PyResult<String> {
    let mut result = String::new();
    for item in items.try_iter()? {
        let part = _serialize_item(&item?)?;
        if part.is_empty() {
            continue;
        }
        if !result.is_empty() {
            result.push('\n');
        }
        result.push_str(&part);
    }
    Ok(result)
}

#[pyfunction]
fn _extract_text(response: &Obj<'_>) -> PyResult<String> {
    let types = response.py().import("openai.types.responses")?;
    let message = types.getattr("ResponseOutputMessage")?;
    let text = types.getattr("ResponseOutputText")?;
    let mut output = String::new();
    for item in response.getattr("output")?.try_iter()? {
        let item = item?;
        if !item.is_instance(&message)? {
            continue;
        }
        for block in item.getattr("content")?.try_iter()? {
            let block = block?;
            if block.is_instance(&text)? {
                let value = block.getattr("text")?;
                if value.is_truthy()? {
                    output.push_str(&value.extract::<String>()?);
                }
            }
        }
    }
    Ok(output)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(is_context_overflow, m)?)?;
    m.add_function(wrap_pyfunction!(_content_text, m)?)?;
    m.add_function(wrap_pyfunction!(_serialize_item, m)?)?;
    m.add_function(wrap_pyfunction!(_serialize_items, m)?)?;
    m.add_function(wrap_pyfunction!(_extract_text, m)?)
}

#[test]
fn truncation_counts_characters_not_bytes() {
    let text = "🦉".repeat(OUTPUT_LIMIT);
    assert_eq!(bounded(text.clone()), text);
    assert_eq!(bounded(format!("{text}x")), format!("{text}\n[truncated]"));
}
