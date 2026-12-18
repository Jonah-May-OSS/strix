"""Tests for how a scan's cost is split between agents on differently priced models."""

from __future__ import annotations

import pytest
from agents.usage import Usage, serialize_usage

from strix.interface.viewer import native
from strix.report import usage as usage_module
from strix.report.usage import LLMUsageLedger


# USD per token, as LiteLLM would estimate it. A model not listed cannot be priced.
_RATES = {"openai/cheap": 0.0001, "openai/pricey": 0.0009}


@pytest.fixture(autouse=True)
def _prices(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(usage_module, "_configured_prices", lambda: (None, None))
    monkeypatch.setattr(
        usage_module,
        "_estimate_litellm_cost",
        lambda usage, model: _RATES.get(model or "", 0.0) * usage.total_tokens or None,
    )


def _ledger(agents: dict[str, tuple[str, int]]) -> LLMUsageLedger:
    ledger = LLMUsageLedger()
    for agent_id, (model, tokens) in agents.items():
        usage = Usage(requests=1, input_tokens=tokens, total_tokens=tokens)
        ledger.record(agent_id=agent_id, usage=usage, model=model)
    return ledger


def _costs(ledger: LLMUsageLedger) -> dict[str, float]:
    return {agent["agent_id"]: agent["cost"] for agent in ledger.to_record()["agents"]}


def test_a_resumed_scan_keeps_splitting_by_model_price() -> None:
    ledger = _ledger({"low": ("openai/cheap", 1000), "high": ("openai/pricey", 1000)})
    ledger.record_observed_cost(2.0)
    resumed = LLMUsageLedger()
    resumed.hydrate(ledger.to_record())

    assert _costs(resumed) == pytest.approx(_costs(ledger))

    for each in (ledger, resumed):
        each.record(
            agent_id="low",
            usage=Usage(requests=1, input_tokens=8000, total_tokens=8000),
            model="openai/cheap",
        )
        each.record_observed_cost(1.6)

    # Estimates are now $0.90 each, so the $3.60 reported is split evenly.
    assert _costs(resumed) == pytest.approx(_costs(ledger))
    assert _costs(resumed) == {"low": pytest.approx(1.8), "high": pytest.approx(1.8)}


def test_a_record_saved_without_estimates_still_loads() -> None:
    ledger = _ledger({"low": ("openai/cheap", 1000), "high": ("openai/pricey", 1000)})
    record = ledger.to_record()
    for agent in record["agents"]:
        del agent["estimated_cost"]
    resumed = LLMUsageLedger()

    resumed.hydrate(record)

    assert _costs(resumed) == pytest.approx(_costs(ledger))


def test_allocation_cache_tracks_rates_subscription_and_new_usage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = _ledger({"low": ("openai/cheap", 1000)})
    assert ledger.total_cost == 0.1
    monkeypatch.setattr(usage_module, "_configured_prices", lambda: ("openai/cheap", (2, 8, None)))
    assert ledger.total_cost == 0.002
    ledger.zero_cost = True
    assert _costs(ledger) == {"low": 0.0}
    ledger.zero_cost = False
    ledger.record(agent_id="low", usage=Usage(requests=1, input_tokens=2000), model="openai/cheap")
    assert ledger.total_cost == 0.006
    ledger.hydrate({})
    assert ledger.total_cost == 0.0


def test_worker_error_does_not_reuse_stale_or_zero_cost(monkeypatch: pytest.MonkeyPatch) -> None:
    ledger = _ledger({"a": ("openai/cheap", 1000)})
    assert ledger.total_cost == 0.1
    ledger.record_observed_cost(2.0)

    def unavailable(*_args: object) -> bytes:
        raise OSError

    with monkeypatch.context() as isolated:
        isolated.setattr(usage_module, "terminal_stats", unavailable)
        with pytest.raises(OSError):
            _ = ledger.total_cost
    assert ledger.total_cost == 2.0
    assert _costs(ledger) == {"a": 2.0}


def test_accounting_replays_after_a_lost_response_and_restart(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = _ledger({"a": ("openai/cheap", 1000)})
    first = ledger.to_record()
    ledger.record_observed_cost(1.23)

    def lose_reply(binary: str, request: bytes) -> bytes:
        native.terminal_stats(binary, request)
        raise OSError("response lost")

    with monkeypatch.context() as isolated:
        isolated.setattr(usage_module, "terminal_stats", lose_reply)
        with pytest.raises(OSError):
            ledger.to_record()
    restored = ledger.to_record()
    assert restored["observed_cost"] == 1.23
    assert restored["requests"] == first["requests"]
    native._stats_pipe.close()
    assert ledger.to_record() == restored


def test_mixed_ledger_snapshots_match_sdk_counts_and_entries() -> None:
    aggregate = Usage()
    ledger = LLMUsageLedger()
    for i in range(12):
        row = Usage(requests=1, input_tokens=i + 10, output_tokens=3, total_tokens=i + 13)
        row.input_tokens_details.cached_tokens = i
        row.output_tokens_details.reasoning_tokens = 1
        aggregate.add(row)
        ledger.record(agent_id=str(i % 2), usage=row)
    nested = Usage()
    nested.add(aggregate)
    ledger.record(agent_id="other", usage=nested)
    aggregate.add(nested)
    result = ledger.to_record()
    for key, value in serialize_usage(aggregate).items():
        assert result[key] == value, key
    resumed = LLMUsageLedger()
    resumed.hydrate(result)
    assert resumed.to_record() == result
