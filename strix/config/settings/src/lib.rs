//! Settings schema and validation for the SDK-facing data models.
#[macro_use]
#[path = "../../../src/schema.rs"]
mod schema;
use pyo3::prelude::*;
use schema::*;

use pyo3::types::PyTuple;
fn before(model: &Model<'_, '_>, fields: &[&str], validator: &Obj<'_>) -> PyResult<()> {
    let py = validator.py();
    let decorator = py.import("pydantic")?.call_method(
        "field_validator",
        PyTuple::new(py, fields)?,
        Some(&kwargs!(py,"mode"=>"before")),
    )?;
    let name = validator.getattr("__name__")?.extract::<String>()?;
    model
        .attrs
        .set_item(format!("_{name}"), decorator.call1((validator,))?)
}

#[pymodule(gil_used = true)]
fn settings(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let config = py.import("strix.config")?;
    let settings = py.import("pydantic_settings")?;
    let s = Schema::new(
        m,
        settings.getattr("BaseSettings")?,
        kwargs!(py,"case_sensitive"=>false,"populate_by_name"=>true,"extra"=>"ignore"),
    )?;

    let string = s.builtins.getattr("str")?;
    let integer = s.builtins.getattr("int")?;
    let float = s.builtins.getattr("float")?;
    let strings = s.builtins.getattr("list")?.get_item(&string)?;
    let headers = s.builtins.getattr("dict")?.get_item((&string, &string))?;
    let opt_string = s.optional(&string)?;

    let boolean = s.builtins.getattr("bool")?;
    let opt_float = s.optional(&float)?;
    let opt_headers = s.optional(&headers)?;
    let opt_body = s.optional(
        &s.builtins
            .getattr("dict")?
            .get_item((&string, s.typing.getattr("Any")?))?,
    )?;
    let names = s
        .typing
        .getattr("Annotated")?
        .get_item((&strings, settings.getattr("NoDecode")?))?;
    m.add(
        "ReasoningEffort",
        s.literal(&["none", "minimal", "low", "medium", "high", "xhigh", "max"])?,
    )?;
    m.add("ApiType", s.literal(&["responses", "chat_completions"])?)?;
    m.add("DEFAULT_MAX_TURNS", 500)?;

    let model = s.model("LlmSettings")?;
    model.field(
        "model",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "STRIX_LLM"),
    )?;
    model.field("effort_models", &names, &kwargs!(py, "default_factory" => s.builtins.getattr("list")?, "alias" => "STRIX_EFFORT_LLMS"))?;
    model.field("api_type", &s.optional(&m.getattr("ApiType")?)?, &kwargs!(py, "default" => py.None(), "validation_alias" => s.pydantic.call_method1("AliasChoices",("STRIX_API_TYPE","STRIX_FORCE_API"))?, "description" => "Force 'responses' or 'chat_completions' API path"))?;
    model.field("api_key", &opt_string, &kwargs!(py, "default" => py.None(), "validation_alias" => s.pydantic.call_method1("AliasChoices",("LLM_API_KEY","OPENAI_API_KEY"))?, "repr" => false))?;
    model.field("api_base", &opt_string, &kwargs!(py, "default" => py.None(), "validation_alias" => s.pydantic.call_method1("AliasChoices",("LLM_API_BASE","OPENAI_API_BASE","OPENAI_BASE_URL","LITELLM_BASE_URL","OLLAMA_API_BASE"))?))?;
    model.field(
        "extra_headers",
        &opt_headers,
        &kwargs!(py, "default" => py.None(), "alias" => "LLM_EXTRA_HEADERS", "repr" => false),
    )?;
    model.field(
        "extra_body",
        &opt_body,
        &kwargs!(py, "default" => py.None(), "alias" => "LLM_EXTRA_BODY", "repr" => false),
    )?;
    model.field(
        "reasoning_effort",
        &m.getattr("ReasoningEffort")?,
        &kwargs!(py, "default" => "high", "alias" => "STRIX_REASONING_EFFORT"),
    )?;
    model.field("input_cost_per_mtok", &opt_float, &kwargs!(py, "default" => py.None(), "ge" => 0, "allow_inf_nan" => false, "alias" => "STRIX_LLM_INPUT_COST_PER_MTOK"))?;
    model.field("output_cost_per_mtok", &opt_float, &kwargs!(py, "default" => py.None(), "ge" => 0, "allow_inf_nan" => false, "alias" => "STRIX_LLM_OUTPUT_COST_PER_MTOK"))?;
    model.field("cached_input_cost_per_mtok", &opt_float, &kwargs!(py, "default" => py.None(), "ge" => 0, "allow_inf_nan" => false, "alias" => "STRIX_LLM_CACHED_INPUT_COST_PER_MTOK"))?;
    model.field(
        "force_required_tool_choice",
        &boolean,
        &kwargs!(py, "default" => false, "alias" => "STRIX_FORCE_REQUIRED_TOOL_CHOICE"),
    )?;
    model.field(
        "parallel_tool_calls",
        &boolean,
        &kwargs!(py, "default" => false, "alias" => "STRIX_PARALLEL_TOOL_CALLS"),
    )?;
    model.field(
        "prompt_cache",
        &boolean,
        &kwargs!(py, "default" => true, "alias" => "STRIX_PROMPT_CACHE"),
    )?;
    model.field(
        "cache_block_tokens",
        &integer,
        &kwargs!(py, "default" => 128, "ge" => 1, "alias" => "STRIX_CACHE_BLOCK_TOKENS"),
    )?;
    model.field(
        "openrouter_sticky_sessions",
        &boolean,
        &kwargs!(py, "default" => false, "alias" => "STRIX_OPENROUTER_STICKY_SESSIONS"),
    )?;
    model.field(
        "pause_on_provider_quota",
        &boolean,
        &kwargs!(py, "default" => false, "alias" => "STRIX_PAUSE_ON_PROVIDER_QUOTA"),
    )?;
    model.field(
        "disable_streaming",
        &boolean,
        &kwargs!(py, "default" => false, "alias" => "LLM_DISABLE_STREAMING"),
    )?;
    model.field(
        "timeout",
        &integer,
        &kwargs!(py, "default" => 300, "alias" => "LLM_TIMEOUT"),
    )?;
    model.field(
        "preflight_timeout",
        &integer,
        &kwargs!(py, "default" => 30, "ge" => 1, "alias" => "LLM_PREFLIGHT_TIMEOUT"),
    )?;
    model.field(
        "stream_idle_timeout",
        &integer,
        &kwargs!(py, "default" => 300, "ge" => 0, "alias" => "LLM_STREAM_IDLE_TIMEOUT"),
    )?;
    model.field(
        "stream_first_event_timeout",
        &integer,
        &kwargs!(py, "default" => 120, "ge" => 0, "alias" => "LLM_STREAM_FIRST_EVENT_TIMEOUT"),
    )?;
    model.field(
        "stream_total_timeout",
        &integer,
        &kwargs!(py, "default" => 600, "ge" => 0, "alias" => "LLM_STREAM_TOTAL_TIMEOUT"),
    )?;
    model.field(
        "max_tool_calls_per_turn",
        &integer,
        &kwargs!(py, "default" => 32, "ge" => 0, "alias" => "LLM_MAX_TOOL_CALLS_PER_TURN"),
    )?;
    before(
        &model,
        &["api_type", "reasoning_effort"],
        &config.getattr("normalize_case")?,
    )?;
    before(
        &model,
        &["effort_models"],
        &config.getattr("split_effort_models")?,
    )?;
    model.finish()?;

    let model = s.model("DedupeSettings")?;
    model.field(
        "model",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "STRIX_DEDUPE_MODEL"),
    )?;
    model.field(
        "reasoning_effort",
        &s.optional(&m.getattr("ReasoningEffort")?)?,
        &kwargs!(py, "default" => py.None(), "alias" => "STRIX_DEDUPE_REASONING_EFFORT"),
    )?;
    model.field(
        "api_key",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "DEDUPE_LLM_API_KEY", "repr" => false),
    )?;
    model.field(
        "api_base",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "DEDUPE_LLM_API_BASE"),
    )?;
    model.field("extra_headers", &opt_headers, &kwargs!(py, "default" => py.None(), "alias" => "DEDUPE_LLM_EXTRA_HEADERS", "repr" => false))?;
    model.field(
        "extra_body",
        &opt_body,
        &kwargs!(py, "default" => py.None(), "alias" => "DEDUPE_LLM_EXTRA_BODY", "repr" => false),
    )?;
    before(
        &model,
        &["reasoning_effort"],
        &config.getattr("normalize_case")?,
    )?;
    model.finish()?;

    let model = s.model("ActionApprovalSettings")?;
    model.field(
        "enabled",
        &boolean,
        &kwargs!(py, "default" => false, "alias" => "STRIX_ACTION_APPROVALS"),
    )?;
    model.field(
        "mode",
        &s.literal(&["auto", "ask"])?,
        &kwargs!(py, "default" => "ask", "alias" => "STRIX_ACTION_APPROVAL_MODE"),
    )?;
    model.field(
        "model",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "STRIX_ACTION_APPROVAL_MODEL"),
    )?;
    model.field("timeout_seconds", &float, &kwargs!(py, "default" => 300, "gt" => 0, "allow_inf_nan" => false, "alias" => "STRIX_ACTION_APPROVAL_TIMEOUT_SECONDS"))?;
    model.field(
        "on_timeout",
        &s.literal(&["block", "allow"])?,
        &kwargs!(py, "default" => "block", "alias" => "STRIX_ACTION_APPROVAL_ON_TIMEOUT"),
    )?;
    model.field(
        "api_key",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "ACTION_APPROVAL_API_KEY", "repr" => false),
    )?;
    model.field(
        "api_base",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "ACTION_APPROVAL_API_BASE"),
    )?;
    before(
        &model,
        &["mode", "on_timeout"],
        &config.getattr("normalize_case")?,
    )?;
    model.finish()?;

    let model = s.model("ContextSettings")?;
    model.attrs.set_item(
        "__doc__",
        "Context-window management: per-tool-output caps and history compaction.",
    )?;
    model.field(
        "auto_compact",
        &boolean,
        &kwargs!(py, "default" => true, "alias" => "STRIX_CONTEXT_AUTO_COMPACT"),
    )?;
    model.field(
        "compact_buffer_tokens",
        &integer,
        &kwargs!(py, "default" => 20000, "gt" => 0, "alias" => "STRIX_CONTEXT_BUFFER_TOKENS"),
    )?;
    model.field(
        "keep_tokens",
        &integer,
        &kwargs!(py, "default" => 8000, "gt" => 0, "alias" => "STRIX_CONTEXT_KEEP_TOKENS"),
    )?;
    model.field(
        "fallback_context_tokens",
        &integer,
        &kwargs!(py, "default" => 200000, "gt" => 0, "alias" => "STRIX_CONTEXT_FALLBACK_TOKENS"),
    )?;
    model.field(
        "summary_max_tokens",
        &integer,
        &kwargs!(py, "default" => 4096, "gt" => 0, "alias" => "STRIX_CONTEXT_SUMMARY_TOKENS"),
    )?;
    model.field(
        "tool_output_max_tokens",
        &integer,
        &kwargs!(py, "default" => 8000, "gt" => 0, "alias" => "STRIX_TOOL_OUTPUT_MAX_TOKENS"),
    )?;
    model.field(
        "tool_output_max_lines",
        &integer,
        &kwargs!(py, "default" => 2000, "gt" => 0, "alias" => "STRIX_TOOL_OUTPUT_MAX_LINES"),
    )?;
    model.field("tool_output_max_bytes", &integer, &kwargs!(py, "default" => 50 * 1024, "ge" => 1024, "alias" => "STRIX_TOOL_OUTPUT_MAX_BYTES"))?;
    model.finish()?;

    let model = s.model("RuntimeSettings")?;
    model.field(
        "image",
        &string,
        &kwargs!(py, "default" => "ghcr.io/usestrix/strix-sandbox:1.4.2", "alias" => "STRIX_IMAGE"),
    )?;
    model.field(
        "backend",
        &string,
        &kwargs!(py, "default" => "docker", "alias" => "STRIX_RUNTIME_BACKEND"),
    )?;
    model.field(
        "max_context_images",
        &integer,
        &kwargs!(py, "default" => 3, "ge" => 0, "alias" => "STRIX_MAX_CONTEXT_IMAGES"),
    )?;
    model.finish()?;

    let model = s.model("TelemetrySettings")?;
    model.field(
        "enabled",
        &boolean,
        &kwargs!(py, "default" => true, "alias" => "STRIX_TELEMETRY"),
    )?;
    model.field(
        "run_record_timings",
        &boolean,
        &kwargs!(py, "default" => false, "alias" => "STRIX_RUN_RECORD_TIMINGS"),
    )?;
    model.finish()?;
    m.add(
        "WebSearchProvider",
        s.literal(&["auto", "perplexity", "exa"])?,
    )?;
    m.add(
        "ExaSearchType",
        s.literal(&[
            "auto",
            "fast",
            "instant",
            "deep-lite",
            "deep",
            "deep-reasoning",
        ])?,
    )?;

    let model = s.model("IntegrationSettings")?;
    model.field(
        "perplexity_api_key",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "PERPLEXITY_API_KEY", "repr" => false),
    )?;
    model.field(
        "exa_api_key",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "EXA_API_KEY", "repr" => false),
    )?;
    model.field(
        "web_search_provider",
        &m.getattr("WebSearchProvider")?,
        &kwargs!(py, "default" => "auto", "alias" => "STRIX_WEB_SEARCH_PROVIDER"),
    )?;
    model.field(
        "exa_search_type",
        &m.getattr("ExaSearchType")?,
        &kwargs!(py, "default" => "auto", "alias" => "STRIX_EXA_SEARCH_TYPE"),
    )?;
    model.field(
        "exa_num_results",
        &integer,
        &kwargs!(py, "default" => 5, "ge" => 1, "le" => 100, "alias" => "STRIX_EXA_NUM_RESULTS"),
    )?;
    model.field(
        "postman_api_key",
        &opt_string,
        &kwargs!(py, "default" => py.None(), "alias" => "POSTMAN_API_KEY", "repr" => false),
    )?;
    model.finish()?;

    let model = s.model("ViewerSettings")?;
    model.field(
        "app_url",
        &string,
        &kwargs!(py, "default" => "https://app.strix.ai", "alias" => "STRIX_APP_URL"),
    )?;
    model.finish()?;

    let model = s.model("Settings")?;
    model.field(
        "llm",
        &m.getattr("LlmSettings")?,
        &kwargs!(py, "default_factory" => m.getattr("LlmSettings")?),
    )?;
    model.field(
        "dedupe",
        &m.getattr("DedupeSettings")?,
        &kwargs!(py, "default_factory" => m.getattr("DedupeSettings")?),
    )?;
    model.field(
        "action_approvals",
        &m.getattr("ActionApprovalSettings")?,
        &kwargs!(py, "default_factory" => m.getattr("ActionApprovalSettings")?),
    )?;
    model.field(
        "runtime",
        &m.getattr("RuntimeSettings")?,
        &kwargs!(py, "default_factory" => m.getattr("RuntimeSettings")?),
    )?;
    model.field(
        "context",
        &m.getattr("ContextSettings")?,
        &kwargs!(py, "default_factory" => m.getattr("ContextSettings")?),
    )?;
    model.field(
        "telemetry",
        &m.getattr("TelemetrySettings")?,
        &kwargs!(py, "default_factory" => m.getattr("TelemetrySettings")?),
    )?;
    model.field(
        "integrations",
        &m.getattr("IntegrationSettings")?,
        &kwargs!(py, "default_factory" => m.getattr("IntegrationSettings")?),
    )?;
    model.field(
        "viewer",
        &m.getattr("ViewerSettings")?,
        &kwargs!(py, "default_factory" => m.getattr("ViewerSettings")?),
    )?;
    model.finish()?;
    Ok(())
}
