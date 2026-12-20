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
    m.add_function(wrap_pyfunction!(select_split, m)?)?;
    m.add_function(wrap_pyfunction!(previous_summary, m)?)?;
    m.add_function(wrap_pyfunction!(fit_to_tokens, m)?)?;
    m.add_function(wrap_pyfunction!(summary_output_tokens, m)?)?;
    m.add_function(wrap_pyfunction!(summary_input_budget, m)?)?;
    m.add_function(wrap_pyfunction!(summary_plan, m)?)?;
    m.add_function(wrap_pyfunction!(_is_tool_call, m)?)?;
    m.add_function(wrap_pyfunction!(_is_tool_output, m)?)?;
    m.add_function(wrap_pyfunction!(_open_calls_at, m)?)?;
    m.add_function(wrap_pyfunction!(split_cached_prefix, m)?)?;
    m.add_function(wrap_pyfunction!(transcript_split, m)?)?;
    m.add_function(wrap_pyfunction!(first_tagged_message, m)?)?;
    m.add_function(wrap_pyfunction!(fit_text, m)?)?;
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

// Prefix counts include the boundary before the first message. An orphaned
// output in imported history must never produce a negative count.
fn kind(item: &Obj<'_>, name: &str) -> PyResult<bool> {
    let Ok(row) = item.cast::<PyDict>() else {
        return Ok(false);
    };
    row.call_method1("get", ("type",))?.eq(name)
}

#[pyfunction]
fn _is_tool_call(item: &Obj<'_>) -> PyResult<bool> {
    kind(item, "function_call")
}

#[pyfunction]
fn _is_tool_output(item: &Obj<'_>) -> PyResult<bool> {
    kind(item, "function_call_output")
}

#[pyfunction]
fn _open_calls_at(items: &Bound<'_, PyList>) -> PyResult<Vec<usize>> {
    let mut counts = Vec::with_capacity(items.len() + 1);
    let mut open = 0usize;
    counts.push(open);
    for item in items.iter() {
        if _is_tool_call(&item)? {
            open += 1;
        } else if _is_tool_output(&item)? {
            open = open.saturating_sub(1);
        }
        counts.push(open);
    }
    Ok(counts)
}

/// Providers with cache injection use one system message per section.
/// Other providers receive the same text with only the separators removed.
#[pyfunction]
fn split_cached_prefix<'p>(
    system: &Obj<'p>,
    model_input: &Obj<'p>,
    settings: &Obj<'p>,
    marker: &str,
) -> PyResult<(Obj<'p>, Obj<'p>)> {
    if !system.is_truthy()? || !system.contains(marker)? {
        return Ok((system.clone(), model_input.clone()));
    }
    let py = system.py();
    let extra = settings.getattr("extra_args")?;
    if !extra.is_truthy()? || !extra.contains("cache_control_injection_points")? {
        return Ok((
            system.call_method1("replace", (marker, ""))?,
            model_input.clone(),
        ));
    }
    let out = PyList::empty(py);
    let append = |role: &str, content: &Obj<'_>| -> PyResult<()> {
        let entry = PyDict::new(py);
        entry.set_item("role", role)?;
        entry.set_item("content", content)?;
        out.append(entry)
    };
    for item in system.call_method1("split", (marker,))?.try_iter()? {
        let part = item?;
        if part.call_method0("strip")?.is_truthy()? {
            append("system", &part)?;
        }
    }
    if model_input.is_instance_of::<PyString>() {
        append("user", model_input)?;
    } else {
        out.call_method1("extend", (model_input,))?;
    }
    Ok((py.None().into_bound(py), out.into_any()))
}

#[test]
fn cached_prefix_omits_blank_sections_without_trimming_text() -> PyResult<()> {
    Python::attach(|py| {
        let settings = py.import("types")?.call_method0("SimpleNamespace")?;
        let extra = PyDict::new(py);
        settings.setattr("extra_args", &extra)?;
        let system = PyString::new(py, " one | |two");
        let input = PyString::new(py, "request");
        let (plain, original) = split_cached_prefix(&system, &input, &settings, "|")?;
        assert!(plain.eq(" one  two")? && original.is(&input));
        extra.set_item("cache_control_injection_points", false)?;
        let (none, messages) = split_cached_prefix(&system, &input, &settings, "|")?;
        assert!(none.is_none() && messages.len()? == 3);
        assert!(messages.get_item(0)?.get_item("content")?.eq(" one ")?);
        assert!(messages.get_item(2)?.get_item("role")?.eq("user")?);
        Ok(())
    })
}

#[pyfunction]
fn transcript_split(
    model: &str,
    items: &Bound<'_, PyList>,
    keep_tokens: i64,
    measure: &Obj<'_>,
) -> PyResult<usize> {
    let mut total = 0i64;
    let mut boundary = items.len();
    for i in (0..items.len()).rev() {
        let text = _serialize_item(&items.get_item(i)?)?;
        total = total.saturating_add(measure.call1((model, text))?.extract::<i64>()?);
        if total > keep_tokens {
            break;
        }
        boundary = i;
    }
    let counts = _open_calls_at(items)?;
    while boundary > 0 && counts.get(boundary).is_some_and(|&n| n != 0) {
        boundary -= 1;
    }
    Ok(boundary)
}

#[pyfunction]
fn first_tagged_message(head: &Bound<'_, PyList>, tag: &str) -> PyResult<Option<String>> {
    for item in head.iter() {
        let Ok(row) = item.cast::<PyDict>() else {
            continue;
        };
        if row.call_method1("get", ("role",))?.eq("user")? {
            let text = _content_text(&row.call_method1("get", ("content",))?)?;
            if text.starts_with(tag) {
                return Ok(Some(text));
            }
        }
    }
    Ok(None)
}

/// Keep equal Unicode character counts at both ends. Measure the full
/// candidate including the omission notice on every iteration.
#[pyfunction]
fn fit_text<'p>(
    model: &str,
    text: &Bound<'p, PyString>,
    max_tokens: isize,
    marker: &str,
    measure: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    use pyo3::types::PySlice;
    let fits = |s: &Obj<'_>| -> PyResult<bool> {
        Ok(measure.call1((model, s))?.extract::<isize>()? <= max_tokens)
    };
    if fits(text)? {
        return Ok(text.clone().into_any());
    }
    let len = text.len()? as isize;
    let mut keep = max_tokens.saturating_mul(2);
    loop {
        let left = text.get_item(PySlice::new(text.py(), 0, keep, 1))?;
        let right = text.get_item(PySlice::new(text.py(), len.saturating_sub(keep), len, 1))?;
        let value = left.add(marker)?.add(right)?;
        if fits(&value)? || keep <= 0 {
            return Ok(value);
        }
        keep = (keep as f64 * 0.8) as isize;
    }
}

#[test]
fn imported_transcripts_keep_parallel_pairs_together() -> PyResult<()> {
    Python::attach(|py| {
        let rows = PyList::empty(py);
        for ty in [
            "function_call_output",
            "function_call",
            "function_call",
            "function_call_output",
            "function_call_output",
        ] {
            let row = PyDict::new(py);
            row.set_item("type", ty)?;
            rows.append(row)?;
        }
        assert_eq!(_open_calls_at(&rows)?, [0, 0, 1, 2, 1, 0]);
        let one = py.import("itertools")?.call_method1("repeat", (1,))?;
        let count = py.import("unittest.mock")?.getattr("Mock")?.call0()?;
        count.setattr("side_effect", one)?;
        assert_eq!(transcript_split("sample", &rows, 2, &count)?, 1);
        Ok(())
    })
}

fn compaction(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.llm.compaction")
}

#[pyfunction]
fn select_split(model: &str, items: &Bound<'_, PyList>, keep_tokens: i64) -> PyResult<usize> {
    transcript_split(
        model,
        items,
        keep_tokens,
        &compaction(items.py())?.getattr("count_tokens")?,
    )
}

#[pyfunction]
fn previous_summary(head: &Bound<'_, PyList>) -> PyResult<Option<String>> {
    first_tagged_message(
        head,
        &compaction(head.py())?
            .getattr("_CHECKPOINT_TAG")?
            .extract::<String>()?,
    )
}

#[pyfunction]
fn fit_to_tokens<'p>(
    model: &str,
    text: &Bound<'p, PyString>,
    max_tokens: isize,
) -> PyResult<Obj<'p>> {
    let api = compaction(text.py())?;
    fit_text(
        model,
        text,
        max_tokens,
        &api.getattr("_HEAD_TRUNCATED_MARKER")?.extract::<String>()?,
        &api.getattr("count_tokens")?,
    )
}

#[pyfunction]
fn summary_output_tokens(py: Python<'_>, model: &str) -> PyResult<i64> {
    let api = compaction(py)?;
    let cap = api
        .call_method0("load_settings")?
        .getattr("context")?
        .getattr("summary_max_tokens")?
        .extract::<i64>()?;
    Ok(cap.min(api.call_method1("output_limit", (model,))?.extract()?))
}

fn input_room(window: i64, output: i64, overhead: i64) -> i64 {
    // Reserve an additional 256 tokens for wrapper text.
    window
        .saturating_sub(output)
        .saturating_sub(overhead)
        .saturating_sub(256)
        .max(0)
}

#[pyfunction]
fn summary_input_budget(py: Python<'_>, model: &str, previous: Option<&str>) -> PyResult<i64> {
    let api = compaction(py)?;
    let mut overhead = api
        .call_method1(
            "count_tokens",
            (model, api.getattr("_SUMMARY_INSTRUCTIONS")?),
        )?
        .extract::<i64>()?;
    if let Some(text) = previous.filter(|v| !v.is_empty()) {
        overhead =
            overhead.saturating_add(api.call_method1("count_tokens", (model, text))?.extract()?);
    }
    Ok(input_room(
        api.call_method1("context_window", (model,))?.extract()?,
        summary_output_tokens(py, model)?,
        overhead,
    ))
}

type Plan<'p> = (Obj<'p>, Option<String>, Bound<'p, PyList>, i64);

/// Measure a local snapshot only. Keep the untrimmed tail and count the
/// previous checkpoint against the new request's input allowance.
#[pyfunction]
fn summary_plan<'p>(
    model: &str,
    context: &Obj<'p>,
    items: &Bound<'p, PyList>,
    instructions: &str,
    tools_text: &str,
    force: bool,
) -> PyResult<Option<Plan<'p>>> {
    let py = items.py();
    let api = compaction(py)?;
    let window = api
        .call_method1("context_window", (model,))?
        .extract::<i64>()?;
    let reserve = context
        .getattr("compact_buffer_tokens")?
        .extract::<i64>()?
        .max(api.call_method1("output_limit", (model,))?.extract()?);
    let keep = context.getattr("keep_tokens")?.extract::<i64>()?;
    let text = format!("{instructions}\n{tools_text}\n{}", _serialize_items(items)?);
    let used = api
        .call_method1("count_tokens", (model, text))?
        .extract::<i64>()?;
    if !force && used <= keep.max(window.saturating_sub(reserve)) {
        return Ok(None);
    }
    let split = select_split(model, items, keep)?;
    let head = items.get_slice(0, split);
    let previous = previous_summary(&head)?;
    let budget = summary_input_budget(py, model, previous.as_deref())?;
    if head.is_empty() {
        return Ok(None);
    }
    if budget <= 0 {
        api.getattr("logger")?.call_method1(
            "warning",
            (
                "skipping compaction for %s: no room to summarise within its context window",
                model,
            ),
        )?;
        return Ok(None);
    }
    let text = PyString::new(py, &_serialize_items(&head)?);
    Ok(Some((
        fit_to_tokens(model, &text, budget as isize)?,
        previous,
        items.get_slice(split, items.len()),
        used,
    )))
}

#[test]
fn summary_allowance_accounts_for_wrapper_and_saturates() {
    assert_eq!(input_room(2000, 500, 244), 1000);
    assert_eq!(input_room(100, 100, 0), 0);
    assert_eq!(input_room(100, i64::MAX, i64::MAX), 0);
}
