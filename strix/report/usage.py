"""SDK bindings for the Rust report usage ledger."""

from __future__ import annotations

import json
import logging
import threading
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from strix.config.loader import load_settings
from strix.interface.viewer.native import terminal_stats
from strix.report.pricing import pricing_models
from strix.report.writer import reporter_path


if TYPE_CHECKING:
    from agents.usage import Usage


logger = logging.getLogger(__name__)

Prices = tuple[float | None, float | None, float | None]


def _configured_prices() -> tuple[str | None, Prices | None]:
    llm = load_settings().llm
    prices = (llm.input_cost_per_mtok, llm.output_cost_per_mtok, llm.cached_input_cost_per_mtok)
    if all(price is None for price in prices):
        return None, None
    return (llm.model or "").strip() or None, prices


def _encode(value: object) -> bytes:
    return json.dumps(value, allow_nan=False, separators=(",", ":")).encode()


class LLMUsageLedger:
    """SDK adapter. Keep serialized receipts for recovery across reporter restarts."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.zero_cost = False
        self._id = uuid4().hex
        self._journal: list[bytes] = []
        self._offset = 0
        self._cached: tuple[tuple[Any, ...], float] | None = None

    def _append(self, kind: str, **fields: Any) -> None:
        event = _encode({"kind": kind, **fields})
        with self._lock:
            self._journal.append(event)
            if len(self._journal) - self._offset >= 128:
                self._request("cost")

    def _request(self, mode: str) -> Any:
        with self._lock:
            model, rates = _configured_prices()
            key = (len(self._journal), self.zero_cost, model, rates)
            if mode == "cost" and self._cached and self._cached[0] == key:
                return self._cached[1]
            binary = reporter_path()
            offset = self._offset
            while True:
                header = _encode(
                    {
                        "mode": mode,
                        "model": model,
                        "rates": rates,
                        "subscription": self.zero_cost,
                        "id": self._id,
                        "offset": offset,
                    }
                )
                request = b"ledger\t" + header + b"\t" + b"\t".join(self._journal[offset:])
                reply = terminal_stats(binary, request)
                if reply.strip() != b"replay":
                    break
                if offset == 0:
                    raise OSError("Usage journal recovery failed")
                offset = 0
            value = json.loads(reply)
            if mode != "delta":
                self._cached = (key, float(value["cost"] if mode == "record" else value))
            self._offset = len(self._journal)
            return value

    def record(
        self,
        *,
        agent_id: str,
        usage: Usage | None,
        agent_name: str | None = None,
        model: str | None = None,
    ) -> bool:
        if usage is None or not _usage_has_activity(usage):
            return False
        from agents.usage import serialize_usage

        estimate = None if self.zero_cost else _estimate_litellm_cost(usage, model)
        self._append(
            "add",
            id=str(agent_id or "unknown"),
            name=agent_name,
            model=model,
            usage=serialize_usage(usage),
            estimate=estimate or 0.0,
        )
        return True

    def record_observed_cost(self, cost: float) -> None:
        if not self.zero_cost and isinstance(cost, int | float) and cost > 0:
            self._append("observed", cost=float(cost))

    def record_provider(
        self,
        provider: str,
        *,
        agent_id: str | None,
        input_tokens: int,
        cached_tokens: int,
        cost: float,
        cache_block_tokens: int,
    ) -> None:
        self._append(
            "provider",
            provider=provider,
            input=input_tokens,
            cached=cached_tokens,
            agent=agent_id,
            block=cache_block_tokens,
            cost=None if self.zero_cost else cost,
        )

    @property
    def total_cost(self) -> float:
        return float(self._request("cost"))

    def to_record(self) -> dict[str, Any]:
        return dict(self._request("record"))

    def process_totals(self) -> dict[str, Any]:
        return dict(self._request("delta"))

    def hydrate(self, raw_usage: Any) -> None:
        # Restore into a distinct journal. Only swap once the worker acknowledges it.
        replacement = LLMUsageLedger()
        replacement.zero_cost = self.zero_cost
        if isinstance(raw_usage, dict) and raw_usage:
            rows = []
            for row in raw_usage.get("agents") or []:
                if not isinstance(row, dict):
                    continue
                if "estimated_cost" not in row and raw_usage.get("observed_cost") is not None:
                    model = row.get("model")
                    priced = False
                    if isinstance(model, str):
                        from agents.usage import deserialize_usage

                        try:
                            priced = bool(_estimate_litellm_cost(deserialize_usage(row), model))
                        except (TypeError, ValueError, AttributeError):
                            logger.warning("Invalid legacy usage row")
                    rows.append({**row, "priced": priced})
                else:
                    rows.append(row)
            replacement._append("restore", record={**raw_usage, "agents": rows})
            # Journal the original allocation so replay preserves the process
            # boundary even if configured prices subsequently change.
            replacement._append("checkpoint", cost=replacement.total_cost)
        with self._lock:
            self._id = replacement._id
            self._journal = replacement._journal
            self._offset = replacement._offset
            self._cached = replacement._cached


def _usage_has_activity(usage: Usage) -> bool:
    return bool(
        usage.requests
        or usage.input_tokens
        or usage.output_tokens
        or usage.total_tokens
        or usage.request_usage_entries
    )


def _estimate_litellm_cost(usage: Usage, model: str | None) -> float | None:
    if not model:
        return None

    entries = list(usage.request_usage_entries)
    if not entries:
        return _estimate_litellm_entry_cost(usage, model)

    total = 0.0
    estimated_any = False
    for entry in entries:
        cost = _estimate_litellm_entry_cost(entry, model)
        if cost is None:
            continue
        total += cost
        estimated_any = True

    return total if estimated_any else None


def _estimate_litellm_entry_cost(entry: Any, model: str) -> float | None:
    prompt_tokens = _int_or_zero(getattr(entry, "input_tokens", 0))
    completion_tokens = _int_or_zero(getattr(entry, "output_tokens", 0))
    total_tokens = _int_or_zero(getattr(entry, "total_tokens", 0))
    if total_tokens <= 0:
        total_tokens = prompt_tokens + completion_tokens
    if total_tokens <= 0:
        return None

    usage_payload: dict[str, Any] = {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
    }
    prompt_details = _details_to_dict(getattr(entry, "input_tokens_details", None))
    completion_details = _details_to_dict(getattr(entry, "output_tokens_details", None))
    if prompt_details:
        usage_payload["prompt_tokens_details"] = prompt_details
    if completion_details:
        usage_payload["completion_tokens_details"] = completion_details

    from litellm import completion_cost

    for resolved in pricing_models(model, ledger=True):
        try:
            cost = completion_cost(
                completion_response={"model": resolved, "usage": usage_payload},
                model=resolved,
            )
        except Exception:  # nosec B112  # noqa: BLE001, S112
            continue
        if cost > 0:
            return float(cost)
    logger.debug("LiteLLM cost estimate unavailable for model %s", model)
    return None


def _details_to_dict(details: Any) -> dict[str, Any]:
    if details is None:
        return {}
    if isinstance(details, list):
        for item in details:
            result = _details_to_dict(item)
            if result:
                return result
        return {}
    if hasattr(details, "model_dump"):
        return _details_to_dict(details.model_dump())
    if not isinstance(details, dict):
        return {}
    return {str(k): v for k, v in details.items() if v is not None}


def _int_or_zero(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0
