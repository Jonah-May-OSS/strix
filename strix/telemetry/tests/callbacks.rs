//! Local SDK objects only. No model calls or live HTTP requests.
use pyo3::{prelude::*, types::PyDict};
use serde_json::{json, Value};

type Obj<'p> = Bound<'p, PyAny>;
const BLOCK: &str = r#"{"type":"error","error":{"type":"invalid_request_error","message":"Output blocked by content filtering policy"},"request_id":"req_011CVBodyOnly00"}"#;

// LiteLLM imports both submodules during package initialization. Acquire
// the parent import lock first, even when Rust runs these tests in parallel.
fn provider_module<'p>(py: Python<'p>, name: &str) -> PyResult<Bound<'p, PyModule>> {
    py.import("litellm")?;
    py.import(name)
}

fn obj(py: Python<'_>, value: Value) -> PyResult<Obj<'_>> {
    py.import("json")?
        .call_method1("loads", (value.to_string(),))
}

struct Callback<'p> {
    log: Bound<'p, PyModule>,
    args: Obj<'p>,
    record: Obj<'p>,
    response: Obj<'p>,
}

impl<'p> Callback<'p> {
    fn new(py: Python<'p>, stream: bool) -> PyResult<Self> {
        let log = py.import("strix.llm.request_log")?;
        let args = obj(
            py,
            json!({
                "model":"anthropic/claude-sonnet-4-5","custom_llm_provider":"anthropic",
                "litellm_call_id":"call-1","stream":stream,
                "standard_logging_object":{
                    "model":"claude-sonnet-4-5","custom_llm_provider":"anthropic",
                    "api_base":"https://api.anthropic.com","stream":stream,
                    "litellm_call_id":"call-1","hidden_params":{"additional_headers":{},"response_cost":0.0123}
                },
                "litellm_params":{"api_base":"https://api.anthropic.com","api_key":"sk-ant-secret"},
                "messages":[{"role":"user","content":"SECRET PROMPT"}]
            }),
        )?;
        let record = args.get_item("standard_logging_object")?;
        let ns = py.import("types")?.getattr("SimpleNamespace")?;
        let usage = obj(
            py,
            json!({"prompt_tokens":120,"completion_tokens":30,"total_tokens":150,
            "prompt_tokens_details":null,"cache_read_input_tokens":100}),
        )?;
        let response = ns.call0()?;
        response.setattr("id", "msg_01abc")?;
        response.setattr("usage", ns.call((), Some(usage.cast::<PyDict>()?))?)?;
        response.setattr("_hidden_params", PyDict::new(py))?;
        response.setattr(
            "choices",
            obj(py, json!([{"message":{"content":"SECRET COMPLETION"}}]))?,
        )?;
        Ok(Self {
            log,
            args,
            record,
            response,
        })
    }

    fn header(&self, id: &str) -> PyResult<()> {
        self.record
            .get_item("hidden_params")?
            .get_item("additional_headers")?
            .set_item("llm_provider-request-id", id)
    }

    fn event(&self, outcome: &str, millis: u32) -> PyResult<Obj<'p>> {
        let py = self.log.py();
        let options = PyDict::new(py);
        options.set_item("outcome", outcome)?;
        let dt = py.import("datetime")?;
        let start = dt
            .getattr("datetime")?
            .call_method1("fromisoformat", ("2026-09-19T12:00:00+00:00",))?;
        let end = start.add(dt.call_method1("timedelta", (0, 0, millis * 1000))?)?;
        let response = if outcome == "success" {
            self.response.clone()
        } else {
            py.None().into_bound(py)
        };
        self.log.call_method(
            "event_from_litellm",
            (&self.args, response, start, end),
            Some(&options),
        )
    }

    fn failed(&self, exc: Obj<'p>, code: &str) -> PyResult<Obj<'p>> {
        let py = self.log.py();
        let info = PyDict::new(py);
        info.set_item("error_code", code)?;
        info.set_item("error_class", exc.get_type().getattr("__name__")?)?;
        info.set_item("llm_provider", "anthropic")?;
        info.set_item("error_message", exc.str()?)?;
        self.record.set_item("error_information", info)?;
        self.args.set_item("exception", exc)?;
        self.event("error", 1)
    }

    fn anthropic_error(&self, status: u16, message: &str, headers: Value) -> PyResult<Obj<'p>> {
        let py = self.log.py();
        let options = PyDict::new(py);
        options.set_item(
            "headers",
            py.import("httpx")?
                .call_method1("Headers", (obj(py, headers)?,))?,
        )?;
        let exc = provider_module(py, "litellm.llms.anthropic.common_utils")?.call_method(
            "AnthropicError",
            (status, message),
            Some(&options),
        )?;
        self.failed(exc, &status.to_string())
    }
}

#[test]
fn successful_event_preserves_usage_and_omits_content() -> PyResult<()> {
    Python::attach(|py| {
        let c = Callback::new(py, false)?;
        c.header("req_ok_123456")?;
        c.args.set_item("response_cost", 0.0123)?;
        let event = c.event("success", 850)?;
        let expected = obj(
            py,
            json!({
                "route":"litellm","outcome":"success","status_code":200,"provider":"anthropic",
                "model":"anthropic/claude-sonnet-4-5","api_host":"api.anthropic.com",
                "provider_request_id":"req_ok_123456","response_id":"msg_01abc","call_id":"call-1",
                "duration_ms":850,"input_tokens":120,"output_tokens":30,"total_tokens":150,
                "cached_input_tokens":100,"cost_usd":0.0123,"error_type":null,"error_message":null
            }),
        )?;
        for (name, value) in expected.cast::<PyDict>()?.iter() {
            assert!(
                event.getattr(name.extract::<String>()?)?.eq(value)?,
                "{name}"
            );
        }
        let data = event.call_method0("to_dict")?.str()?.to_string();
        for secret in ["SECRET PROMPT", "SECRET COMPLETION", "sk-ant-secret"] {
            assert!(!data.contains(secret));
        }
        Ok(())
    })
}

#[test]
fn response_headers_fall_back_to_hidden_parameters() -> PyResult<()> {
    Python::attach(|py| {
        let c = Callback::new(py, false)?;
        c.response.setattr(
            "_hidden_params",
            obj(
                py,
                json!({"additional_headers":{"llm_provider-request-id":"req_hidden_1"}}),
            )?,
        )?;
        assert!(c
            .event("success", 1)?
            .getattr("provider_request_id")?
            .eq("req_hidden_1")?);
        Ok(())
    })
}

#[test]
fn failure_identifier_precedence_and_provider_messages() -> PyResult<()> {
    Python::attach(|py| {
        for (status, message, header, expected) in [
            (
                400,
                BLOCK,
                Some("req_HeaderWins01"),
                Some("req_HeaderWins01"),
            ),
            (400, BLOCK, None, Some("req_011CVBodyOnly00")),
            (
                529,
                "overloaded",
                Some("req_from_exc_hdr"),
                Some("req_from_exc_hdr"),
            ),
            (500, "internal error", None, None),
            (401, "invalid x-api-key", None, None),
        ] {
            let c = Callback::new(py, false)?;
            if status == 400 {
                if let Some(id) = header {
                    c.header(id)?;
                }
            }
            let headers = header.map_or(json!({}), |id| json!({"request-id":id}));
            let result = c.anthropic_error(status, message, headers)?;
            assert!(result.getattr("outcome")?.eq("error")?);
            assert!(result.getattr("status_code")?.eq(status)?);
            assert!(result.getattr("error_type")?.eq("AnthropicError")?);
            assert_eq!(
                result
                    .getattr("provider_request_id")?
                    .extract::<Option<String>>()?
                    .as_deref(),
                expected
            );
            assert!(result.getattr("error_message")?.eq(message)?);
        }
        Ok(())
    })
}

#[test]
fn errors_without_exceptions_use_logging_information() -> PyResult<()> {
    Python::attach(|py| {
        let c = Callback::new(py, false)?;
        c.record.set_item(
            "error_information",
            obj(
                py,
                json!({
                    "error_code":"429","error_class":"RateLimitError","llm_provider":"anthropic",
                    "error_message":r#"rate limited "request_id": "req_slo_only01""#
                }),
            )?,
        )?;
        let event = c.event("error", 1)?;
        assert!(event.getattr("status_code")?.eq(429)?);
        assert!(event.getattr("error_type")?.eq("RateLimitError")?);
        assert!(event.getattr("provider_request_id")?.eq("req_slo_only01")?);
        Ok(())
    })
}

#[test]
fn timeouts_have_no_status_or_request_id() -> PyResult<()> {
    Python::attach(|py| {
        let request = py
            .import("httpx")?
            .call_method1("Request", ("POST", "https://api.anthropic.com/v1/messages"))?;
        let exc = py
            .import("openai")?
            .call_method1("APITimeoutError", (request,))?;
        let event = Callback::new(py, false)?.failed(exc, "")?;
        assert!(event.getattr("outcome")?.eq("error")?);
        assert!(event.getattr("status_code")?.is_none());
        assert!(event.getattr("error_type")?.eq("APITimeoutError")?);
        assert!(event.getattr("response_headers")?.is_none());
        assert!(event.getattr("response_bytes")?.is_none());
        assert!(event.getattr("provider_request_id")?.is_none());
        Ok(())
    })
}

#[test]
fn streaming_flags_and_first_token_timing() -> PyResult<()> {
    Python::attach(|py| {
        let c = Callback::new(py, true)?;
        c.header("req_stream1")?;
        let first = c.event("success", 3000)?;
        assert!(first.getattr("time_to_first_token_ms")?.is_none());
        assert!(first.getattr("provider_request_id")?.eq("req_stream1")?);
        let dt = py.import("datetime")?;
        for ms in [100, 420] {
            let time = first
                .getattr("started_at")?
                .add(dt.call_method1("timedelta", (0, 0, ms * 1000))?)?;
            c.args.set_item("completion_start_time", time)?;
            let event = c.event("success", 3000)?;
            assert!(event.getattr("streaming")?.is_truthy()?);
            assert!(event.getattr("duration_ms")?.eq(3000)?);
            assert!(event.getattr("time_to_first_token_ms")?.eq(ms)?);
            let data = event.call_method0("to_dict")?;
            assert!(data.get_item("time_to_first_token_ms")?.eq(ms)?);
            assert!(!data.contains("rate_limit")?);
            for key in [
                "request_bytes",
                "response_bytes",
                "finish_reason",
                "response_headers",
                "details",
            ] {
                assert!(data.contains(key)?);
            }
        }
        let failed = Callback::new(py, true)?.anthropic_error(400, BLOCK, json!({}))?;
        assert!(failed.getattr("streaming")?.is_truthy()?);
        assert!(failed
            .getattr("provider_request_id")?
            .eq("req_011CVBodyOnly00")?);
        Ok(())
    })
}

#[test]
fn request_bytes_prefer_adapter_payload_without_logging_headers() -> PyResult<()> {
    Python::attach(|py| {
        for stream in [false, true] {
            let c = Callback::new(py, stream)?;
            let payload = if stream {
                json!(r#"{"model":"claude-sonnet-4-5","messages":[],"max_tokens":1,"stream":true}"#)
            } else {
                json!({"model":"claude-sonnet-4-5","system":"S","messages":[],"max_tokens":1})
            };
            let expected = if let Some(text) = payload.as_str() {
                text.len()
            } else {
                payload.to_string().len()
            };
            c.args.set_item(
                "additional_args",
                obj(
                    py,
                    json!({"complete_input_dict":payload,"headers":{"x-api-key":"sk-ant-secret"}}),
                )?,
            )?;
            let event = c.event("success", 50)?;
            assert!(event.getattr("request_bytes")?.eq(expected)?);
            assert!(!event
                .call_method0("to_dict")?
                .str()?
                .contains("sk-ant-secret")?);
        }
        Ok(())
    })
}

#[test]
fn gateway_identifiers_exclude_cloudflare_ray() -> PyResult<()> {
    Python::attach(|py| {
        let c = Callback::new(py, false)?;
        let generation = obj(
            py,
            json!({"cf-ray":"a3f5d8f23fde88dc-PDX","x-generation-id":"gen-1790127690-M8vfqPTAr"}),
        )?;
        assert!(c
            .log
            .call_method1("request_id_from_reply", (generation,))?
            .eq("gen-1790127690-M8vfqPTAr")?);
        let ray = obj(py, json!({"cf-ray":"a3f5-PDX"}))?;
        for name in ["request_id_from_reply", "request_id_from_headers"] {
            assert!(c.log.call_method1(name, (&ray,))?.is_none());
        }
        let body =
            r#"{"type":"error","error":{"type":"not_found_error"},"request_id":"req_body1"}"#;
        let event = c.anthropic_error(
            404,
            body,
            json!({"cf-ray":"a3f5-PDX","content-type":"application/json"}),
        )?;
        assert!(event.getattr("provider_request_id")?.eq("req_body1")?);
        assert!(c
            .log
            .call_method1("request_id_from_reply", (&ray, body))?
            .eq("req_body1")?);
        assert!(c
            .log
            .call_method1("request_id_from_reply", (&ray, "no id here"))?
            .is_none());
        Ok(())
    })
}

#[test]
fn configured_gateway_precedes_provider_default() -> PyResult<()> {
    Python::attach(|py| {
        let c = Callback::new(py, false)?;
        c.args.set_item(
            "litellm_params",
            obj(py, json!({"api_base":"https://openrouter.ai/api/v1/"}))?,
        )?;
        c.record
            .set_item("api_base", "https://openrouter.ai/api/v1")?;
        c.record
            .get_item("hidden_params")?
            .set_item("api_base", "https://api.openai.com")?;
        assert!(c
            .event("success", 1)?
            .getattr("api_host")?
            .eq("openrouter.ai")?);
        Ok(())
    })
}

#[test]
fn successful_event_measures_content_and_filters_metadata() -> PyResult<()> {
    Python::attach(|py| {
        let c = Callback::new(py, false)?;
        let headers = json!({"request-id":"req_ok","anthropic-ratelimit-requests-remaining":"49",
            "anthropic-ratelimit-tokens-remaining":"39000","anthropic-organization-id":"org-123"});
        let hidden = c.record.get_item("hidden_params")?;
        for (name, value) in headers.as_object().unwrap() {
            hidden
                .get_item("additional_headers")?
                .set_item(format!("llm_provider-{name}"), value.as_str().unwrap())?;
        }
        hidden.set_item("model_id", "m-1")?;
        c.record.set_item("cache_hit", false)?;
        let mut params = json!({"max_tokens":4096,"temperature":0,"tools":[{"name":"a"},{"name":"b"}],
            "extra_headers":{"authorization":"Bearer x"}});
        c.args
            .set_item("optional_params", obj(py, params.clone())?)?;
        let mut body = params.clone();
        body["model"] = json!("anthropic/claude-sonnet-4-5");
        body["messages"] = json!([{"role":"user","content":"SECRET PROMPT"}]);
        let choice = py.import("types")?.call_method0("SimpleNamespace")?;
        choice.setattr("finish_reason", "tool_calls")?;
        choice.setattr(
            "provider_specific_fields",
            obj(py, json!({"stop_sequence":null}))?,
        )?;
        c.response.setattr("choices", vec![choice])?;
        c.response.setattr("system_fingerprint", "fp_1")?;
        // Preserve the SDK's dataclass representation when projecting usage details.
        let fields = c.response.getattr("usage")?.getattr("__dict__")?;
        let ty = py
            .import("dataclasses")?
            .call_method1("make_dataclass", ("Usage", fields.call_method0("keys")?))?;
        c.response
            .setattr("usage", ty.call((), Some(fields.cast::<PyDict>()?))?)?;
        let event = c.event("success", 1)?;
        assert!(event.getattr("request_bytes")?.eq(body.to_string().len())?);
        assert!(event.getattr("response_bytes")?.gt(0)?);
        assert!(event.getattr("finish_reason")?.eq("tool_calls")?);
        assert!(event.getattr("response_headers")?.eq(obj(py, headers)?)?);
        let details = event.getattr("details")?;
        params.as_object_mut().unwrap().remove("extra_headers");
        params["message_count"] = json!(1);
        params["tool_count"] = json!(2);
        assert!(details.get_item("request")?.eq(obj(py, params)?)?);
        let response = details.get_item("response")?;
        assert!(response.get_item("id")?.eq("msg_01abc")?);
        assert!(response.get_item("system_fingerprint")?.eq("fp_1")?);
        assert!(response
            .get_item("usage")?
            .get_item("cache_read_input_tokens")?
            .eq(100)?);
        assert!(response
            .get_item("choice")?
            .eq(obj(py, json!({"finish_reason":"tool_calls"}))?)?);
        assert!(response.get_item("choice_count")?.eq(1)?);
        assert!(details.get_item("litellm")?.eq(obj(
            py,
            json!({"response_cost":0.0123,"model_id":"m-1","cache_hit":false})
        )?)?);
        assert!(event.getattr("time_to_first_token_ms")?.is_none());
        let data = event.call_method0("to_dict")?.str()?.to_string();
        for secret in ["SECRET PROMPT", "SECRET COMPLETION", "Bearer x"] {
            assert!(!data.contains(secret));
        }
        Ok(())
    })
}

#[test]
fn rate_limit_error_preserves_reply_size_and_headers() -> PyResult<()> {
    Python::attach(|py| {
        let c = Callback::new(py, false)?;
        c.args
            .set_item("optional_params", obj(py, json!({"max_tokens":10}))?)?;
        let body = r#"{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}"#;
        let headers = json!({"request-id":"req_429","retry-after":"7","anthropic-ratelimit-requests-remaining":"0","content-type":"application/json"});
        let event = c.anthropic_error(429, body, headers.clone())?;
        assert!(event.getattr("status_code")?.eq(429)?);
        assert!(event.getattr("provider_request_id")?.eq("req_429")?);
        assert!(event.getattr("request_bytes")?.gt(0)?);
        assert!(event.getattr("response_bytes")?.eq(body.len())?);
        assert!(event.getattr("response_headers")?.eq(obj(py, headers)?)?);
        let details = event.getattr("details")?;
        assert!(details
            .get_item("request")?
            .eq(obj(py, json!({"max_tokens":10,"message_count":1}))?)?);
        assert!(details
            .get_item("error")?
            .get_item("llm_provider")?
            .eq("anthropic")?);
        assert!(event.getattr("finish_reason")?.is_none());
        assert!(!event
            .call_method0("to_dict")?
            .str()?
            .contains("sk-ant-secret")?);
        Ok(())
    })
}

#[test]
fn connection_errors_do_not_report_synthetic_http_statuses() -> PyResult<()> {
    Python::attach(|py| {
        let errors = provider_module(py, "litellm.exceptions")?;
        for (kind, code, message, model) in [
            (
                "APIConnectionError",
                500,
                "Connection refused",
                "openrouter/x",
            ),
            ("Timeout", 408, "Request timed out.", "x"),
        ] {
            let args = obj(
                py,
                json!({"message":message,"llm_provider":"openrouter","model":model}),
            )?;
            let exc = errors.call_method(kind, (), Some(args.cast::<PyDict>()?))?;
            assert!(exc.getattr("status_code")?.eq(code)?);
            let event = Callback::new(py, false)?.failed(exc, &code.to_string())?;
            for key in ["status_code", "response_bytes", "provider_request_id"] {
                assert!(event.getattr(key)?.is_none(), "{key}");
            }
        }
        Ok(())
    })
}

#[test]
fn mapped_errors_use_json_bodies_and_distinguish_html() -> PyResult<()> {
    Python::attach(|py| {
        let errors = provider_module(py, "litellm.exceptions")?;
        let overload =
            r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#;
        let auth = r#"{"error":{"message":"User not found.","code":401}}"#;
        for (status, provider, message, body) in [
            (
                529,
                "anthropic",
                format!("AnthropicException - b'{overload}'"),
                Some(overload),
            ),
            (
                502,
                "openrouter",
                "OpenrouterException - <html>bad gateway</html>".to_owned(),
                None,
            ),
            (
                401,
                "openrouter",
                format!("OpenrouterException - {auth}"),
                Some(auth),
            ),
        ] {
            let args = obj(
                py,
                json!({"message":message,"llm_provider":provider,"model":"x"}),
            )?;
            let kind = if status == 401 {
                "AuthenticationError"
            } else {
                args.set_item("status_code", status)?;
                "APIError"
            };
            let exc = errors.call_method(kind, (), Some(args.cast::<PyDict>()?))?;
            if status == 401 {
                assert!(exc.is_instance(&py.import("openai")?.getattr("APIStatusError")?)?);
                assert!(exc.getattr("response")?.getattr("content")?.is_empty()?);
            }
            let headers = if status == 529 {
                json!({"request-id":"req_529"})
            } else {
                json!({"cf-ray":"a3f5-PDX"})
            };
            exc.setattr("litellm_response_headers", obj(py, headers.clone())?)?;
            let event = Callback::new(py, false)?.failed(exc, &status.to_string())?;
            assert!(event.getattr("status_code")?.eq(status)?);
            assert!(event.getattr("response_headers")?.eq(obj(py, headers)?)?);
            let id = event.getattr("provider_request_id")?;
            if status == 529 {
                assert!(id.eq("req_529")?);
            } else {
                assert!(id.is_none());
            }
            let error = event.getattr("details")?.get_item("error")?;
            if let Some(raw) = body {
                assert!(event.getattr("response_bytes")?.eq(raw.len())?);
                assert!(error
                    .get_item("body")?
                    .eq(py.import("json")?.call_method1("loads", (raw,))?)?);
            } else {
                assert!(event.getattr("response_bytes")?.is_none());
                assert!(!error.contains("body")?);
            }
        }
        Ok(())
    })
}
