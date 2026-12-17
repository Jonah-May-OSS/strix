"""SDK-native LLM usage aggregation for scan reports."""

from __future__ import annotations

import json
import logging
import threading
from typing import Any

from agents.usage import Usage, deserialize_usage, serialize_usage
from pydantic import BaseModel, TypeAdapter, ValidationError

from strix.config.loader import load_settings
from strix.interface.viewer.native import terminal_stats
from strix.report.pricing import pricing_models
from strix.report.writer import reporter_path


logger = logging.getLogger(__name__)

Prices = tuple[float | None, float | None, float | None]
AgentCosts = dict[str, tuple[float, float]]


def _configured_prices() -> tuple[str | None, Prices | None]:
    llm = load_settings().llm
    prices = (llm.input_cost_per_mtok, llm.output_cost_per_mtok, llm.cached_input_cost_per_mtok)
    if all(price is None for price in prices):
        return None, None
    return (llm.model or "").strip() or None, prices


def _account(operation: bytes, **fields: Any) -> dict[str, Any]:
    payload = json.dumps(fields, allow_nan=False, separators=(",", ":")).encode()
    # An unavailable worker must never turn an outstanding cost into a zero.
    reply = terminal_stats(reporter_path(), operation + b"\t" + payload)
    return dict(json.loads(reply))


class ProviderUsage(BaseModel):
    """Running totals for one upstream provider OpenRouter routed calls to."""

    requests: int = 0
    input_tokens: int = 0
    cached_tokens: int = 0
    cost: float = 0.0
    # Calls that didn't find the agent's whole previous prompt cached, and the
    # previous-prompt tokens they had to pay for again.
    cache_misses: int = 0
    missed_tokens: int = 0


_PROVIDER_USAGE = TypeAdapter(dict[str, ProviderUsage])


class LLMUsageLedger:
    """Aggregate SDK ``Usage`` objects and attach best-effort cost estimates."""

    def __init__(self) -> None:
        self._provider_lock = threading.Lock()
        self._version = 0
        self.zero_cost = False
        self._reset()

    def _reset(self) -> None:
        self._version += 1
        self._allocation: tuple[tuple[Any, ...], float, AgentCosts] | None = None
        self._total_usage = Usage()
        self._agent_usage: dict[str, Usage] = {}
        self._agent_metadata: dict[str, dict[str, str]] = {}
        self._agent_estimated_cost: dict[str, float] = {}
        self._observed_cost = 0.0
        self._estimated_cost = 0.0
        self._has_observed_cost = False
        # Keyed by upstream provider name, e.g. "Z.AI" or "DeepInfra".
        self._providers: dict[str, dict[str, Any]] = {}
        self._provider_calls: list[dict[str, Any]] = []
        # Each agent's last prompt size, which its next call should find cached.
        self._last_input_tokens: dict[str, int] = {}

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

        normalized_agent_id = str(agent_id or "unknown")
        self._total_usage.add(usage)
        self._agent_usage.setdefault(normalized_agent_id, Usage()).add(usage)

        metadata = self._agent_metadata.setdefault(normalized_agent_id, {})
        if agent_name:
            metadata["agent_name"] = agent_name
        if model:
            metadata["model"] = model

        if not self.zero_cost:
            estimated = _estimate_litellm_cost(usage, model)
            if estimated:
                self._estimated_cost += estimated
                self._agent_estimated_cost[normalized_agent_id] = (
                    self._agent_estimated_cost.get(normalized_agent_id, 0.0) + estimated
                )

        self._version += 1
        return True

    def record_observed_cost(self, cost: float) -> None:
        if self.zero_cost:
            return
        if isinstance(cost, int | float) and cost > 0:
            self._observed_cost += float(cost)
            self._has_observed_cost = True
            self._version += 1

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
        with self._provider_lock:
            self._provider_calls.append(
                {
                    "provider": provider,
                    "input": input_tokens,
                    "cached": cached_tokens,
                    "previous": self._last_input_tokens.get(agent_id, 0) if agent_id else None,
                    "block": cache_block_tokens,
                    "cost": None if self.zero_cost else cost,
                }
            )
            if agent_id:
                self._last_input_tokens[agent_id] = input_tokens
            if len(self._provider_calls) >= 128:
                self._flush_providers()

    def _flush_providers(self) -> None:
        """Commit only a successful response. A replacement worker can retry the same batch."""
        if self._provider_calls:
            self._providers = _account(
                b"providers", totals=self._providers, calls=self._provider_calls
            )
            self._provider_calls.clear()

    def _costs(self) -> tuple[float, AgentCosts]:
        model, rates = _configured_prices()
        key = (self._version, self.zero_cost, model, rates)
        saved = self._allocation
        if saved is not None and saved[0] == key:
            return saved[1], saved[2]
        if not self._agent_usage and not self._observed_cost and not self._estimated_cost:
            return 0.0, {}

        ids = list(self._agent_usage)
        rows = []
        for aid in ids:
            usage = self._agent_usage[aid]
            rows.append(
                {
                    "configured": self._agent_metadata.get(aid, {}).get("model") == model,
                    "estimate": self._agent_estimated_cost.get(aid, 0.0),
                    "input": _int_or_zero(usage.input_tokens),
                    "output": _int_or_zero(usage.output_tokens),
                    "cached": _int_or_zero(getattr(usage.input_tokens_details, "cached_tokens", 0)),
                    "total": _int_or_zero(usage.total_tokens),
                }
            )
        result = _account(
            b"usage",
            agents=rows,
            subscription=self.zero_cost,
            rates=rates,
            observed=self._observed_cost if self._has_observed_cost else None,
            estimated=self._estimated_cost,
        )
        costs = {
            aid: (cost, estimate)
            for aid, (cost, estimate) in zip(ids, result["agents"], strict=True)
        }
        total = float(result["total"])
        self._allocation = key, total, costs
        return total, costs

    @property
    def total_cost(self) -> float:
        return self._costs()[0]

    def to_record(self) -> dict[str, Any]:
        record = serialize_usage(self._total_usage)
        record["cost"], costs = self._costs()
        record["observed_cost"] = self._observed_cost if self._has_observed_cost else None
        with self._provider_lock:
            self._flush_providers()
            record["providers"] = {name: tally.copy() for name, tally in self._providers.items()}
        record["agents"] = []
        for agent_id in sorted(costs):
            metadata = self._agent_metadata.get(agent_id, {})
            cost, estimate = costs[agent_id]
            record["agents"].append(
                {
                    **serialize_usage(self._agent_usage[agent_id]),
                    "agent_id": agent_id,
                    "agent_name": metadata.get("agent_name") or agent_id,
                    "model": metadata.get("model"),
                    "cost": cost,
                    "estimated_cost": estimate,
                }
            )
        return record

    def hydrate(self, raw_usage: Any) -> None:
        self._reset()
        if not isinstance(raw_usage, dict):
            return

        try:
            providers = _PROVIDER_USAGE.validate_python(raw_usage.get("providers") or {})
            self._providers = {key: tally.model_dump() for key, tally in providers.items()}
        except ValidationError:
            logger.exception("Failed to hydrate llm_usage providers from run.json")

        try:
            self._total_usage = deserialize_usage(raw_usage)
        except Exception:
            logger.exception("Failed to hydrate aggregate llm_usage from run.json")
            self._total_usage = Usage()

        persisted_cost = _float_or_zero(raw_usage.get("cost"))
        self._observed_cost = persisted_cost
        self._estimated_cost = persisted_cost
        observed_cost = raw_usage.get("observed_cost")
        if observed_cost is not None:
            self._observed_cost = _float_or_zero(observed_cost)
            self._has_observed_cost = True

        for raw_agent in raw_usage.get("agents") or []:
            if not isinstance(raw_agent, dict):
                continue
            agent_id = str(raw_agent.get("agent_id") or "").strip()
            if not agent_id:
                continue
            try:
                self._agent_usage[agent_id] = deserialize_usage(raw_agent)
            except Exception:
                logger.exception("Failed to hydrate llm_usage for agent %s", agent_id)
                self._agent_usage[agent_id] = Usage()

            metadata: dict[str, str] = {}
            agent_name = raw_agent.get("agent_name")
            model = raw_agent.get("model")
            # An unpriced model's cost is its share of the observed cost, which is
            # worked out again as that grows rather than kept at the saved amount.
            if not self._has_observed_cost or _estimate_litellm_cost(
                self._agent_usage[agent_id], model if isinstance(model, str) else None
            ):
                self._agent_estimated_cost[agent_id] = _float_or_zero(raw_agent.get("cost"))
            # A record saved since the estimate was kept has it, and it replaces the
            # amount worked out above from the agent's cost.
            self._agent_estimated_cost[agent_id] = _float_or_zero(
                raw_agent.get("estimated_cost", self._agent_estimated_cost.get(agent_id))
            )
            if isinstance(agent_name, str) and agent_name:
                metadata["agent_name"] = agent_name
            if isinstance(model, str) and model:
                metadata["model"] = model
            self._agent_metadata[agent_id] = metadata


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


def _float_or_zero(value: Any) -> float:
    try:
        result = float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return result if result >= 0 else 0.0
