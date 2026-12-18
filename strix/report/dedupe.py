"""Model adapter for native report comparison and duplicate decision validation."""

from __future__ import annotations

import json
import logging
import time
from typing import TYPE_CHECKING, Any

from agents.models.interface import ModelTracing
from openai.types.responses import ResponseOutputMessage

from strix.config import load_settings
from strix.config.models import (
    StrixProvider,
    configure_sdk_model_defaults,
)
from strix.core.inputs import make_model_settings
from strix.report.state import get_global_report_state
from strix.report.writer import format_document


if TYPE_CHECKING:
    from agents.items import ModelResponse
    from agents.model_settings import ModelSettings
    from agents.models.interface import Model

    from strix.config.settings import DedupeSettings


logger = logging.getLogger(__name__)


def _dedupe_model_settings(
    dedupe: DedupeSettings, model_name: str, request_timeout: float | None
) -> ModelSettings:
    llm = load_settings().llm
    return make_model_settings(
        dedupe.reasoning_effort,
        model_name=model_name,
        force_required_tool_choice=False,
        request_timeout=request_timeout,
        # The main model's headers and body fields apply only when dedupe falls
        # back to the main model; a dedicated dedupe model may route to another
        # provider, which must never receive the main endpoint's credentials or
        # identifiers. A dedicated model gets its own DEDUPE_LLM_EXTRA_HEADERS
        # and DEDUPE_LLM_EXTRA_BODY instead.
        extra_headers=dedupe.extra_headers if dedupe.model else llm.extra_headers,
        extra_body=dedupe.extra_body if dedupe.model else llm.extra_body,
        has_tools=False,
    )


def resolve_dedupe_model(dedupe: DedupeSettings, model_name: str) -> Model:
    """Resolve the dedupe model, bound to its own endpoint when it has one.

    Credentials can't ride on the request: every model implementation already
    passes its own ``api_key``/``base_url``, so the same keys in ``extra_args``
    collide with them and raise before anything is sent. A provider bound to the
    dedupe endpoint keeps it apart from the main model's process-wide defaults.
    """
    api_key = (dedupe.api_key or "").strip() if dedupe.model else ""
    api_base = (dedupe.api_base or "").strip() if dedupe.model else ""
    if not (api_key or api_base):
        return StrixProvider().get_model(model_name)
    return StrixProvider(api_key=api_key or None, base_url=api_base or None).get_model(model_name)


DEDUPE_SYSTEM_PROMPT = """You are an expert vulnerability report deduplication judge.
Your task is to determine if a candidate vulnerability report describes the SAME vulnerability
as any existing report.

CRITICAL DEDUPLICATION RULES:

1. SAME VULNERABILITY means:
   - Same root cause (e.g., "missing input validation" not just "SQL injection")
   - Same affected component/endpoint/file (exact match or clear overlap)
   - Same exploitation method or attack vector
   - Would be fixed by the same code change/patch

2. NOT DUPLICATES if:
   - Different endpoints even with same vulnerability type (e.g., SQLi in /login vs /search)
   - Different parameters in same endpoint (e.g., XSS in 'name' vs 'comment' field)
   - Different root causes (e.g., stored XSS vs reflected XSS in same field)
   - Different severity levels due to different impact
   - One is authenticated, other is unauthenticated

3. ARE DUPLICATES even if:
   - Titles are worded differently
   - Descriptions have different level of detail
   - PoC uses different payloads but exploits same issue
   - One report is more thorough than another
   - Minor variations in technical analysis

4. DEPENDENCY-CVE reports use package identity:
   - Same CVE and same package/ecosystem is a duplicate
   - Same CVE but different package/ecosystem is NOT a duplicate
   - Same package/ecosystem but different CVE is NOT a duplicate

COMPARISON GUIDELINES:
- Focus on the technical root cause, not surface-level similarities
- Same vulnerability type (SQLi, XSS) doesn't mean duplicate - location matters
- Consider the fix: would fixing one also fix the other?
- When uncertain, lean towards NOT duplicate

FIELDS TO ANALYZE:
- title, description: General vulnerability info
- target, endpoint, method: Exact location of vulnerability
- technical_analysis: Root cause details
- poc_description: How it's exploited
- impact: What damage it can cause

Respond with a single JSON object and nothing else:

{
  "is_duplicate": true,
  "duplicate_id": "vuln-0001",
  "confidence": 0.95,
  "reason": "Both reports describe SQL injection in /api/login via the username parameter"
}

Or, if not a duplicate:

{
  "is_duplicate": false,
  "duplicate_id": "",
  "confidence": 0.90,
  "reason": "Different endpoints: candidate is /api/search, existing is /api/login"
}

Rules:
- ``is_duplicate`` is a boolean.
- ``duplicate_id`` is the exact id from existing reports, or "" if not a duplicate.
- ``confidence`` is a number between 0 and 1.
- ``reason`` is a specific explanation mentioning endpoint/parameter/root cause.
- Output ONLY the JSON object — no surrounding prose, no code fences."""


def _extract_text(response: ModelResponse) -> str:
    parts: list[str] = []
    for item in response.output:
        if not isinstance(item, ResponseOutputMessage):
            continue
        for chunk in item.content:
            text = getattr(chunk, "text", None)
            if text:
                parts.append(text)
    return "".join(parts)


async def check_duplicate(
    candidate: dict[str, Any], existing_reports: list[dict[str, Any]]
) -> dict[str, Any]:
    if not existing_reports:
        return {
            "is_duplicate": False,
            "duplicate_id": "",
            "confidence": 1.0,
            "reason": "No existing reports to compare against",
        }

    started = time.monotonic()
    try:
        comparison_data = format_document(
            "report-compare", {"candidate": candidate, "existing_reports": existing_reports}
        )
        if "decision" in comparison_data:
            return dict(comparison_data["decision"])

        settings = load_settings()
        dedupe = settings.dedupe
        model_name = (dedupe.model or "").strip() or settings.llm.model
        if not model_name:
            return {
                "is_duplicate": False,
                "duplicate_id": "",
                "confidence": 0.0,
                "reason": "No LLM model configured; skipping dedupe check",
            }

        user_msg = (
            f"Compare this candidate vulnerability against existing reports:\n\n"
            f"{json.dumps(comparison_data, indent=2)}\n\n"
            f"Respond with ONLY the JSON object described in the system prompt."
        )

        configure_sdk_model_defaults(settings)
        resolved_model = model_name.strip()
        model = resolve_dedupe_model(dedupe, resolved_model)
        response = await model.get_response(
            system_instructions=DEDUPE_SYSTEM_PROMPT,
            input=user_msg,
            model_settings=_dedupe_model_settings(dedupe, resolved_model, settings.llm.timeout),
            tools=[],
            output_schema=None,
            handoffs=[],
            tracing=ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        )
        report_state = get_global_report_state()
        if report_state is not None:
            report_state.record_sdk_usage(
                agent_id="dedupe",
                agent_name="dedupe",
                model=resolved_model,
                usage=response.usage,
            )
        content = _extract_text(response)
        if not content:
            return {
                "is_duplicate": False,
                "duplicate_id": "",
                "confidence": 0.0,
                "reason": "Empty response from LLM",
            }

        result = format_document(
            "report-decision",
            {"content": content, "ids": [item.get("id") for item in existing_reports]},
        )

        logger.info(
            "Deduplication check: is_duplicate=%s, confidence=%.2f, elapsed=%.1fs, reason=%s",
            result["is_duplicate"],
            result["confidence"],
            time.monotonic() - started,
            result["reason"][:100],
        )

    except Exception as e:
        logger.exception(
            "Error during vulnerability deduplication check after %.1fs",
            time.monotonic() - started,
        )
        return {
            "is_duplicate": False,
            "duplicate_id": "",
            "confidence": 0.0,
            "reason": f"Deduplication check failed: {e}",
            "error": str(e),
        }
    else:
        return result
