import argparse
from pathlib import Path
from subprocess import CompletedProcess
from typing import Any

from rich.console import Console

def run_topup(
    console: Console,
    args: argparse.Namespace,
    body: dict[str, Any],
    *,
    as_json: bool,
    token: str | None,
) -> int: ...
def _run_link_wallet_flow(
    console: Console,
    npx_prefix: list[str],
    wallet_url: str,
    body: dict[str, Any],
    body_json: str,
    wallet_env: dict[str, str],
    wallet_root: Path,
    *,
    quiet: bool,
) -> CompletedProcess[str]: ...
def _spend_status(stdout: str) -> dict[str, Any]: ...
def _payment_context(body: dict[str, Any]) -> str: ...
def _mppx_wallet_configured() -> bool: ...
def _link_wallet_authenticated(npx: str) -> bool: ...
def _prepare_link_wallet(console: Console, npx: str, *, as_json: bool) -> str | None: ...
def _wallet_detail(value: str) -> str: ...
