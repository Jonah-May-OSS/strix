//! Public run.json timing rows. Only SDK counters and labels cross this pipe.
use serde::Deserialize;
use serde_json::json;
use std::io;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    Request(Request),
    Tool(Tool),
}

// Serde accepts an ordered sequence for each struct. The bridge sends the
// input values in declaration order, without the SDK's headers or bodies.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    started_at: String,
    agent_id: Option<String>,
    model: String,
    provider: Option<String>,
    upstream: Option<String>,
    outcome: String,
    status: Option<i64>,
    duration_ms: i64,
    ttft_ms: Option<i64>,
    input_tokens: Option<i64>,
    cached_tokens: Option<i64>,
    output_tokens: Option<i64>,
    retry_attempt: i64,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    started_at: String,
    agent_id: Option<String>,
    tool: String,
    duration_ms: i64,
}

pub(super) fn project(input: &str) -> io::Result<String> {
    let patch = match serde_json::from_str::<Event>(input)? {
        Event::Tool(row) => json!({"tool_calls": row}),
        Event::Request(row) => json!({"llm_requests": {
            "started_at": row.started_at,
            "agent_id": row.agent_id,
            "model": row.model,
            "provider": row.upstream.filter(|name| !name.is_empty()).or(row.provider),
            "outcome": row.outcome,
            "status": row.status,
            "duration_ms": row.duration_ms,
            "ttft_ms": row.ttft_ms,
            "input_tokens": row.input_tokens,
            "cached_tokens": row.cached_tokens,
            "output_tokens": row.output_tokens,
            "retry_attempt": row.retry_attempt,
        }}),
    };
    Ok(patch.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn request_timing_uses_upstream_and_retains_counters() -> crate::Result<()> {
        let input = json!({"request":["2026-10-19T12:00:00+00:00","agent-1",
            "openrouter/deepseek/deepseek-v4.1-flash","openrouter","Together",
            "success",200,4200,900,90000,85000,600,0]});
        let patch: Value = serde_json::from_str(&project(&input.to_string())?)?;
        assert_eq!(
            patch,
            json!({"llm_requests":{
                "started_at":"2026-10-19T12:00:00+00:00","agent_id":"agent-1",
                "model":"openrouter/deepseek/deepseek-v4.1-flash","provider":"Together",
                "outcome":"success","status":200,"duration_ms":4200,"ttft_ms":900,
                "input_tokens":90000,"cached_tokens":85000,"output_tokens":600,"retry_attempt":0
            }})
        );
        Ok(())
    }

    #[test]
    fn missing_upstream_and_optional_measurements() -> crate::Result<()> {
        for upstream in [Value::Null, "".into()] {
            let input = json!({"request":["t",null,"m","fallback",upstream,"error",null,0,null,null,null,null,2]});
            let patch: Value = serde_json::from_str(&project(&input.to_string())?)?;
            let row = &patch["llm_requests"];
            assert_eq!(row["provider"], "fallback");
            assert_eq!(row["retry_attempt"], 2);
            for key in [
                "status",
                "ttft_ms",
                "input_tokens",
                "cached_tokens",
                "output_tokens",
                "agent_id",
            ] {
                assert_eq!(row.get(key), Some(&Value::Null));
            }
        }
        Ok(())
    }

    #[test]
    fn tool_timing_has_only_public_fields() -> crate::Result<()> {
        let input = json!({"tool":["t","agent-1","sample",43]});
        let patch: Value = serde_json::from_str(&project(&input.to_string())?)?;
        assert_eq!(
            patch,
            json!({"tool_calls":{"started_at":"t","agent_id":"agent-1","tool":"sample","duration_ms":43}})
        );
        assert!(project(r#"{"tool":["t",null,"sample",43,"extra"]}"#).is_err());
        Ok(())
    }
}
