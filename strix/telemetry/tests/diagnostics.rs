//! Check the installed extension against the real local metadata policy.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use serde_json::{json, Value};

fn diagnostics(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    // Both the native module and SDK import nested OpenAI types. Always
    // initialize the parent package first on parallel test threads.
    py.import("agents")?;
    py.import("strix.telemetry.diagnostics")
}

fn object(py: Python<'_>, value: Value) -> PyResult<Bound<'_, PyAny>> {
    py.import("json")?
        .call_method1("loads", (value.to_string(),))
}

#[test]
fn vendor_headers_are_normalized_and_cookies_removed() -> PyResult<()> {
    Python::attach(|py| {
        let d = diagnostics(py)?;
        let headers = object(
            py,
            json!({
                "llm_provider-anthropic-ratelimit-requests-remaining":"49",
                "Anthropic-RateLimit-Tokens-Reset":"2026-09-19T12:00:00Z",
                "x-ratelimit-limit-requests":5000,"Retry-After":"12","request-id":"req_x",
                "content-type":"application/json","cf-ray":"8f0-FRA","x-should-retry":"false",
                "openai-processing-ms":"812","WWW-Authenticate":"Bearer realm=x",
                "set-cookie":"__cf_bm=abc","x-vendor-new-header":"kept without a code change",
                "x-empty":"   ","x-object":{"not":"a string"}
            }),
        )?;
        let expected = object(
            py,
            json!({
                "anthropic-ratelimit-requests-remaining":"49",
                "anthropic-ratelimit-tokens-reset":"2026-09-19T12:00:00Z",
                "x-ratelimit-limit-requests":"5000","retry-after":"12","request-id":"req_x",
                "content-type":"application/json","cf-ray":"8f0-FRA","x-should-retry":"false",
                "openai-processing-ms":"812","www-authenticate":"Bearer realm=x",
                "x-vendor-new-header":"kept without a code change"
            }),
        )?;
        assert!(d
            .call_method1("headers_from_response", (headers,))?
            .eq(expected)?);
        for empty in [PyDict::new(py).into_any(), py.None().into_bound(py)] {
            assert!(d.call_method1("headers_from_response", (empty,))?.is_none());
        }
        Ok(())
    })
}

#[test]
fn preserves_metadata_and_caps_nested_values() -> PyResult<()> {
    Python::attach(|py| {
        let d = diagnostics(py)?;
        let shared = json!({
            "max_tokens":4096,"temperature":0,"thinking":{"type":"enabled","budget_tokens":1024},
            "extra_headers":{"x-title":"strix"},"api_base":"https://gw.example/v1?tenant=abc",
            "usage":{"input_tokens":10,"cache_creation_input_tokens":3,"server_tool_use":{"web_search_requests":1}},
            "note":"kept as written"
        });
        let mut input = shared.clone();
        input["tools"] = json!([{"name":"t","input_schema":{}}]);
        input["nested"] = json!({"a":{"b":{"c":{"d":{"e":{"f":{"g":1}}}}}}});
        input["empty"] = json!({});
        input["none"] = Value::Null;
        let input = object(py, input)?;
        let when = "2026-09-19T00:00:00+00:00";
        input.set_item(
            "when",
            py.import("datetime")?
                .getattr("datetime")?
                .call_method1("fromisoformat", (when,))?,
        )?;
        let mut expected = shared;
        expected["tools"] = json!([{"name":"t"}]);
        expected["nested"] = json!({"a":{"b":{"c":{"d":{"e":"…"}}}}});
        expected["when"] = json!(when);
        assert!(d
            .call_method1("bound_details", (input,))?
            .eq(object(py, expected)?)?);
        for empty in [json!({}), json!("not a mapping"), json!({"messages":[]})] {
            assert!(d
                .call_method1("bound_details", (object(py, empty)?,))?
                .is_none());
        }
        Ok(())
    })
}

#[test]
fn oversized_details_use_compact_utf8_bytes() -> PyResult<()> {
    Python::attach(|py| {
        let key = "鍵\"";
        let data = PyDict::new(py);
        data.set_item(key, vec!["鍵".repeat(256); 32])?;
        data.set_item("small", 0)?;
        let result = diagnostics(py)?.call_method1("bound_details", (data,))?;
        assert!(result.eq(object(py, json!({"small":0,"_dropped":[key]}))?)?);
        Ok(())
    })
}

#[test]
fn empty_fields_do_not_displace_later_metadata() -> PyResult<()> {
    Python::attach(|py| {
        let data = PyDict::new(py);
        for i in 0..34 {
            data.set_item(i.to_string(), object(py, json!({"empty":[]}))?)?;
        }
        data.set_item("tail", false)?;
        assert!(diagnostics(py)?
            .call_method1("bound_details", (data,))?
            .eq(object(py, json!({"tail":false}))?)?);
        Ok(())
    })
}

#[test]
fn invalid_or_excessive_details_are_omitted() -> PyResult<()> {
    Python::attach(|py| {
        let d = diagnostics(py)?;
        let data = PyDict::new(py);
        data.set_item("invalid", f64::NAN)?;
        assert!(d.call_method1("bound_details", (&data,))?.is_none());
        data.clear();
        data.set_item("too_many", vec![vec![vec![true; 32]; 32]; 32])?;
        assert!(d.call_method1("bound_details", (&data,))?.is_none());
        Ok(())
    })
}

#[test]
fn details_limit_sequences_strings_and_mappings() -> PyResult<()> {
    Python::attach(|py| {
        let data = PyDict::new(py);
        let keys = PyDict::new(py);
        for i in 0..100 {
            keys.set_item(i.to_string(), i)?;
        }
        data.set_item("keys", keys)?;
        data.set_item(
            "items",
            py.import("builtins")?
                .call_method1("range", (1_000_000_000,))?,
        )?;
        data.set_item("long", "z".repeat(1000))?;
        let result = diagnostics(py)?.call_method1("bound_details", (data,))?;
        for (key, n) in [("items", 32), ("long", 256), ("keys", 32)] {
            assert_eq!(result.get_item(key)?.len()?, n);
        }
        Ok(())
    })
}

#[test]
fn json_size_counts_utf8_and_accepts_sdk_objects() -> PyResult<()> {
    Python::attach(|py| {
        let size = diagnostics(py)?.getattr("json_size")?;
        assert!(size
            .call1((object(py, json!({"a":"é"}))?,))?
            .eq(r#"{"a":"é"}"#.len())?);
        assert!(size.call1((py.None(),))?.is_none());
        let args = object(
            py,
            json!({"requests":1,"input_tokens":10,"output_tokens":5,"total_tokens":15}),
        )?;
        let usage =
            py.import("agents.usage")?
                .call_method("Usage", (), Some(args.cast::<PyDict>()?))?;
        let fields = PyDict::new(py);
        fields.set_item("usage", usage)?;
        fields.set_item("output", PyList::empty(py))?;
        fields.set_item("response_id", "r")?;
        let response =
            py.import("agents.items")?
                .call_method("ModelResponse", (), Some(&fields))?;
        for value in [response, py.import("builtins")?.call_method0("object")?] {
            assert!(!size.call1((value,))?.is_none());
        }
        Ok(())
    })
}

#[test]
fn plain_failures_fall_back_to_type_name() -> PyResult<()> {
    Python::attach(|py| {
        let d = diagnostics(py)?;
        for (raw, expected) in [("boom", "boom"), ("", "RuntimeError")] {
            let exc = py
                .import("builtins")?
                .call_method1("RuntimeError", (raw,))?;
            assert!(d.call_method1("failure_text", (exc,))?.eq(expected)?);
        }
        Ok(())
    })
}
