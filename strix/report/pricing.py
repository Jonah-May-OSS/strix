"""Bridge the SDK's local rate catalog to the private Rust model resolver."""

from __future__ import annotations

import json
import logging
import math
from functools import lru_cache
from typing import Any, ClassVar
from uuid import uuid4

from strix.interface.viewer.native import executable, terminal_stats
from strix.report.writer import reporter_path


class _Catalog:
    current: ClassVar[_Catalog | None] = None

    def __init__(self, entries: dict[str, Any]) -> None:
        self.entries = entries
        self.size = len(entries)
        self.key = uuid4().hex


@lru_cache(maxsize=512)
def _lookup(catalog: _Catalog, model: str, provider: str | None, ledger: bool) -> tuple[str, ...]:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or set STRIX_REPORT_BIN")
    query: dict[str, Any] = {
        "key": catalog.key,
        "model": model,
        "provider": provider,
        "ledger": ledger,
    }
    reply = terminal_stats(str(binary), b"pricing\t" + json.dumps(query).encode())
    if reply == b"null\n":
        query["entries"] = [
            (
                name,
                row.get("litellm_provider"),
                row.get("input_cost_per_token"),
                row.get("output_cost_per_token"),
            )
            for name, row in catalog.entries.items()
            if isinstance(row, dict)
        ]
        reply = terminal_stats(
            str(binary), b"pricing\t" + json.dumps(query, allow_nan=False).encode()
        )
    return tuple(json.loads(reply))


def pricing_models(
    model: str, provider: str | None = None, *, ledger: bool = False
) -> tuple[str, ...]:
    """Return best-effort LiteLLM candidates. Never cache a failed worker exchange."""
    try:
        import litellm

        entries = litellm.model_cost
        catalog = _Catalog.current
        if catalog is None or catalog.entries is not entries or catalog.size != len(entries):
            _lookup.cache_clear()
            _Catalog.current = catalog = _Catalog(entries)
        return _lookup(catalog, model, provider, ledger)
    except (ImportError, OSError, ValueError, TypeError, RuntimeError):
        logging.getLogger(__name__).warning("Local model pricing unavailable", exc_info=True)
        return ()


def sdk_quote(payload: dict[str, Any], models: tuple[str, ...]) -> float | None:
    """Call the SDK in native resolver order, ignoring unavailable quotes."""
    from litellm import completion_cost

    for model in models:
        try:
            value = completion_cost(
                completion_response={"model": model, "usage": payload},
                model=model,
            )
            if type(value) in (int, float) and value > 0 and math.isfinite(value):
                return float(value)
        except Exception:  # nosec B112  # noqa: BLE001, S112
            continue
    return None


def _field(source: Any, key: str) -> Any:
    return source.get(key) if isinstance(source, dict) else getattr(source, key, None)


@lru_cache(maxsize=128)
def _receipt(payload: bytes) -> tuple[float | None, int, int]:
    cost, tokens, cached = json.loads(terminal_stats(reporter_path(), b"receipt\t" + payload))
    return cost, tokens, cached


def provider_receipt(
    usage: Any, kwargs: Any = None, hidden: Any = None
) -> tuple[float | None, int, int]:
    """Project only billing fields, shared by the stream and provider callbacks."""
    values = {
        "callback": _field(kwargs, "response_cost"),
        "hidden": _field(hidden, "response_cost"),
        "header": _field(
            _field(hidden, "additional_headers"), "llm_provider-x-litellm-response-cost"
        ),
        "cost": _field(usage, "cost"),
        "upstream": _field(_field(usage, "cost_details"), "upstream_inference_cost"),
        "input": _field(usage, "prompt_tokens"),
        "cached": _field(_field(usage, "prompt_tokens_details"), "cached_tokens"),
    }
    fields = {
        k: v
        for k, v in values.items()
        if isinstance(v, str) or (isinstance(v, int | float) and math.isfinite(v))
    }
    if not fields:
        return None, 0, 0
    fields["byok"] = bool(_field(usage, "is_byok"))
    return _receipt(json.dumps(fields, separators=(",", ":")).encode())
