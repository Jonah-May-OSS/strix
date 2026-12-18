"""SDK bindings for the Rust report usage ledger."""

from __future__ import annotations

import json
import logging
import threading
from time import monotonic_ns
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from strix.config.loader import load_settings
from strix.interface.viewer.native import terminal_stats
from strix.report.pricing import pricing_models, sdk_quote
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
        # This origin belongs to the host, independent of saved runs and
        # reporter restarts. Clock samples never enter the persisted journal.
        self._started_ns = monotonic_ns()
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
            clock = {"clock_ns": [self._started_ns, monotonic_ns()]} if mode == "delta" else {}
            while True:
                header = _encode(
                    {
                        "mode": mode,
                        "model": model,
                        "rates": rates,
                        "subscription": self.zero_cost,
                        "id": self._id,
                        "offset": offset,
                        **clock,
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

        snapshot = serialize_usage(usage)
        estimates = [] if self.zero_cost else _sdk_estimates(snapshot, model)
        self._append(
            "add",
            id=str(agent_id or "unknown"),
            name=agent_name,
            model=model,
            usage=snapshot,
            estimate=estimates,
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

    def hydrate(self, raw_usage: Any) -> dict[str, Any]:
        """Apply a saved ledger only after the worker returns a complete checkpoint."""
        saved = raw_usage if isinstance(raw_usage, dict) else {}
        return self.hydrate_document(_encode(saved), saved)

    def hydrate_document(
        self, payload: bytes, saved: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Decode saved counters only on a canonical match or a legacy SDK request."""
        with self._lock:
            identity = uuid4().hex
            model, rates = _configured_prices()
            header: dict[str, Any] = {
                "id": identity,
                "offset": 0,
                "mode": "import",
                "model": model,
                "rates": rates,
                "subscription": self.zero_cost,
            }
            binary = reporter_path()

            def request() -> bytes:
                return terminal_stats(binary, b"ledger\t" + _encode(header) + b"\t" + payload)

            reply = request()
            try:
                if reply.startswith(b"price\t"):
                    if saved is None:
                        saved = json.loads(payload)
                    indexes = json.loads(reply.split(b"\t", 1)[1])
                    header["priced"] = [i for i in indexes if _legacy_priced(saved["agents"][i])]
                    reply = request()
                event, record = _restored(reply, saved, payload)
                cost = float(record["cost"])
            except (IndexError, KeyError, TypeError, ValueError) as exc:
                raise OSError("Invalid saved usage response") from exc
            self._id = identity
            self._journal = [event]
            self._offset = 1
            self._cached = ((1, self.zero_cost, model, rates), cost)
            return record


def _restored(
    reply: bytes, saved: dict[str, Any] | None, payload: bytes
) -> tuple[bytes, dict[str, Any]]:
    status, event, data = reply.removesuffix(b"\n").split(b"\t")
    if (
        status != b"ready"
        or not event.startswith(b'{"kind":"checkpoint",')
        or not event.endswith(b"}")
    ):
        raise ValueError("Invalid checkpoint")
    if data == b"same":
        record = saved if saved is not None else json.loads(payload)
    else:
        record = json.loads(data)
    if not isinstance(record, dict) or not isinstance(record.get("agents"), list):
        raise TypeError("Missing saved usage record")
    return event, record


def _legacy_priced(row: dict[str, Any]) -> bool:
    """Resolve only the SDK estimates requested for pre-estimate reports."""
    from agents.usage import deserialize_usage, serialize_usage

    try:
        return bool(_sdk_estimates(serialize_usage(deserialize_usage(row)), row["model"]))
    except (TypeError, ValueError, AttributeError):
        logger.warning("Invalid legacy usage row")
        return False


def _usage_has_activity(usage: Usage) -> bool:
    return bool(
        usage.requests
        or usage.input_tokens
        or usage.output_tokens
        or usage.total_tokens
        or usage.request_usage_entries
    )


def _sdk_estimates(snapshot: dict[str, Any], model: str | None) -> list[float]:
    """Request one native batch per priced snapshot, regardless of history length."""
    if not model or not (models := pricing_models(model, ledger=True)):
        return []
    request = b"estimate\t" + _encode(snapshot)
    binary = reporter_path()
    # Preparation is read-only. A broken pipe is safe to retry before calling
    # the SDK or appending the event to the recovery journal.
    try:
        reply = terminal_stats(binary, request)
    except (OSError, ValueError):
        reply = terminal_stats(binary, request)
    payloads = json.loads(reply)
    if not isinstance(payloads, list) or not all(isinstance(row, dict) for row in payloads):
        raise OSError("Invalid usage pricing response")
    return [quote for payload in payloads if (quote := sdk_quote(payload, models)) is not None]
