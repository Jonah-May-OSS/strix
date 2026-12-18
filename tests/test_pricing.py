from __future__ import annotations

import json
from typing import TYPE_CHECKING
from unittest.mock import patch

import litellm
import pytest
from agents.usage import Usage
from pydantic import ValidationError

from strix.config import loader
from strix.config.settings import LlmSettings
from strix.interface.viewer import native
from strix.report import pricing
from strix.report import usage as usage_module
from strix.report.pricing import pricing_models
from strix.report.usage import LLMUsageLedger


if TYPE_CHECKING:
    from pathlib import Path


PRICE_ENV = (
    "STRIX_LLM_INPUT_COST_PER_MTOK",
    "STRIX_LLM_OUTPUT_COST_PER_MTOK",
    "STRIX_LLM_CACHED_INPUT_COST_PER_MTOK",
)


@pytest.fixture(autouse=True)
def _isolated_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in PRICE_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("STRIX_LLM", "gateway/unpriced-model")
    monkeypatch.setattr(loader, "_override", tmp_path / "missing.json")
    monkeypatch.setattr(loader, "_cached", None)


def _usage(input_tokens: int, output_tokens: int = 0, cached_tokens: int = 0) -> Usage:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = input_tokens
    usage.output_tokens = output_tokens
    usage.total_tokens = input_tokens + output_tokens
    usage.input_tokens_details.cached_tokens = cached_tokens
    return usage


def test_real_catalog_prices_survive_worker_restart() -> None:
    assert pricing_models("deepseek-v4-flash") == ("deepseek/deepseek-v4-flash",)
    native._stats_pipe.close()
    grok = pricing_models("grok-4.20-reasoning")
    assert grok and grok[0] in litellm.model_cost
    assert pricing_models("minimax/MiniMax-M3")[0] == "minimax/MiniMax-M3"


def test_ledger_uses_estimate_when_routed_provider_reports_no_cost() -> None:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.output_tokens = 200
    usage.total_tokens = 1200
    ledger = LLMUsageLedger()

    with patch("litellm.completion_cost", return_value=0.42):
        ledger.record(agent_id="a", usage=usage, model="openai/deepseek-v4-flash")

    assert ledger.total_cost == 0.42


def test_ledger_prefers_observed_cost_over_estimate() -> None:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.output_tokens = 200
    usage.total_tokens = 1200
    ledger = LLMUsageLedger()

    with patch("litellm.completion_cost", return_value=0.42):
        ledger.record(agent_id="a", usage=usage, model="openai/deepseek-v4-flash")
    ledger.record_observed_cost(0.17)

    assert ledger.total_cost == 0.17


def test_unpriced_model_without_manual_rates_costs_zero() -> None:
    ledger = LLMUsageLedger()

    ledger.record(agent_id="a", usage=_usage(1000, 200), model="gateway/unpriced-model")

    assert ledger.total_cost == 0.0


def test_manual_rates_price_usage_and_override_observed_cost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_LLM_INPUT_COST_PER_MTOK", "2")
    monkeypatch.setenv("STRIX_LLM_OUTPUT_COST_PER_MTOK", "8")
    ledger = LLMUsageLedger()

    ledger.record(agent_id="a", usage=_usage(1000, 200), model="gateway/unpriced-model")
    ledger.record_observed_cost(0.17)

    assert ledger.total_cost == 0.0036
    assert ledger.to_record()["agents"][0]["cost"] == 0.0036


def test_manual_rates_from_config_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps(
            {
                "env": {
                    "STRIX_LLM_INPUT_COST_PER_MTOK": "2",
                    "STRIX_LLM_OUTPUT_COST_PER_MTOK": "8",
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(loader, "_override", path)
    ledger = LLMUsageLedger()

    ledger.record(agent_id="a", usage=_usage(1000, 200), model="gateway/unpriced-model")

    assert ledger.total_cost == 0.0036


def test_manual_rates_only_price_the_configured_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_LLM_INPUT_COST_PER_MTOK", "2")
    monkeypatch.setenv("STRIX_LLM_OUTPUT_COST_PER_MTOK", "8")
    ledger = LLMUsageLedger()

    ledger.record(agent_id="a", usage=_usage(1000, 200), model="gateway/unpriced-model")
    with patch("litellm.completion_cost", return_value=0.42):
        ledger.record(agent_id="dedupe", usage=_usage(500, 50), model="deepseek/deepseek-v4-flash")
    record = ledger.to_record()

    assert ledger.total_cost == 0.4236
    assert {agent["agent_id"]: agent["cost"] for agent in record["agents"]} == {
        "a": 0.0036,
        "dedupe": 0.42,
    }


def test_hydrated_usage_uses_configured_rates_not_persisted_cost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_LLM_INPUT_COST_PER_MTOK", "2")
    monkeypatch.setenv("STRIX_LLM_OUTPUT_COST_PER_MTOK", "8")
    original = LLMUsageLedger()
    original.record(agent_id="a", usage=_usage(1000, 200), model="gateway/unpriced-model")
    persisted = original.to_record()
    persisted["cost"] = 42.0
    persisted["agents"][0]["cost"] = 42.0
    hydrated = LLMUsageLedger()

    hydrated.hydrate(persisted)

    assert hydrated.total_cost == 0.0036


@pytest.mark.parametrize("value", ["invalid", "-1", "nan", "inf"])
def test_invalid_manual_rate_is_rejected(value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_LLM_INPUT_COST_PER_MTOK", value)
    with pytest.raises(ValidationError):
        LlmSettings()


def test_zero_cost_overrides_manual_rates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_LLM_INPUT_COST_PER_MTOK", "10")
    ledger = LLMUsageLedger()
    ledger.zero_cost = True

    ledger.record(agent_id="a", usage=_usage(1000), model="gateway/unpriced-model")

    assert ledger.total_cost == 0.0


def test_hydrated_estimate_continues_accumulating_new_estimates() -> None:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.output_tokens = 200
    usage.total_tokens = 1200
    ledger = LLMUsageLedger()
    ledger.hydrate({"cost": 0.42})

    with patch("litellm.completion_cost", return_value=0.17):
        ledger.record(agent_id="a", usage=usage, model="openai/deepseek-v4-flash")

    assert ledger.total_cost == 0.59


def test_zero_cost_disables_both_observed_and_estimated_costs() -> None:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.output_tokens = 200
    usage.total_tokens = 1200
    ledger = LLMUsageLedger()
    ledger.zero_cost = True

    with patch("litellm.completion_cost", return_value=0.42) as estimate:
        ledger.record(agent_id="a", usage=usage, model="deepseek-v4-flash")
        ledger.record_observed_cost(1.0)

    estimate.assert_not_called()
    assert ledger.total_cost == 0.0


def test_catalog_replacement_invalidates_cached_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(litellm, "model_cost", {"example": {"litellm_provider": "first"}})
    assert pricing_models("example") == ("first/example",)
    monkeypatch.setattr(litellm, "model_cost", {"example": {"litellm_provider": "second"}})
    assert pricing_models("example") == ("second/example",)


def test_worker_failure_is_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(litellm, "model_cost", {"demo": {"litellm_provider": "local"}})
    with patch.object(pricing, "terminal_stats", side_effect=OSError):
        assert pricing_models("demo") == ()
    assert pricing_models("demo") == ("local/demo",)


def test_price_snapshot_excludes_unrelated_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    row = {"litellm_provider": "local", "extra": "private-marker"}
    monkeypatch.setattr(litellm, "model_cost", {"demo": row})
    with patch.object(pricing, "terminal_stats", wraps=native.terminal_stats) as exchange:
        assert pricing_models("demo") == ("local/demo",)
        assert all(b"private-marker" not in call.args[1] for call in exchange.call_args_list)
        assert pricing_models("demo") == ("local/demo",)
        assert exchange.call_count == 2


def test_receipt_keeps_unrelated_data_out_of_worker() -> None:
    usage = {"prompt_tokens": 9876, "cost": 0.987654, "email": "private"}
    hidden = {
        "additional_headers": {
            "authorization": "private",
            "llm_provider-x-litellm-response-cost": "0.0625",
        }
    }
    with patch.object(pricing, "terminal_stats", wraps=native.terminal_stats) as sent:
        result = pricing.provider_receipt(usage, {"input": "private"}, hidden)
    assert result == (0.0625, 9876, 0)
    assert b"private" not in sent.call_args.args[1]


def test_sdk_quotes_are_batched_and_never_repeated_on_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(usage_module, "pricing_models", lambda *_a, **_kw: ("test/model",))
    usage = Usage()
    for count in [10, 11, 12]:
        usage.add(_usage(count, 3, 4))
    ledger = LLMUsageLedger()
    with (
        patch.object(usage_module, "terminal_stats", wraps=native.terminal_stats) as exchange,
        patch("litellm.completion_cost", side_effect=[0.125, float("nan"), 0.25]) as quote,
    ):
        ledger.record(agent_id="a", usage=usage, model="test/model")
        assert exchange.call_count == 1
        assert exchange.call_args.args[1].startswith(b"estimate\t")
        rows = [call.kwargs["completion_response"]["usage"] for call in quote.call_args_list]
        assert [row["total_tokens"] for row in rows] == [13, 14, 15]
        assert all(row["prompt_tokens_details"]["cached_tokens"] == 4 for row in rows)
        assert ledger.total_cost == 0.375
        native._stats_pipe.close()
        assert ledger.to_record()["cost"] == 0.375
        assert quote.call_count == 3


def test_unpriced_usage_needs_no_pricing_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(usage_module, "pricing_models", lambda *_a, **_kw: ())
    ledger = LLMUsageLedger()
    with patch.object(usage_module, "terminal_stats") as exchange:
        ledger.record(agent_id="a", usage=_usage(10), model="unknown")
        exchange.assert_not_called()


def test_preparation_retries_before_quoting_or_journaling(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(usage_module, "pricing_models", lambda *_a, **_kw: ("test/model",))
    ledger = LLMUsageLedger()
    with (
        patch.object(
            usage_module, "terminal_stats", side_effect=[OSError(), b'[{"total_tokens":10}]']
        ),
        patch("litellm.completion_cost", return_value=0.25) as quote,
    ):
        ledger.record(agent_id="a", usage=_usage(10), model="test/model")
        quote.assert_called_once()
    assert ledger.total_cost == 0.25
    assert ledger.to_record()["requests"] == 1
