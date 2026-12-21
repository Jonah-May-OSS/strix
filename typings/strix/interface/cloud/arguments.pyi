import argparse
from dataclasses import dataclass
from typing import Any, NoReturn

@dataclass(frozen=True)
class P:
    name: str
    kind: str = "str"
    required: bool = False
    help: str = ""
    # Command-line name when the field name collides with a common option.
    flag: str | None = None

@dataclass(frozen=True)
class Cmd:
    method: str
    path: str
    help: str
    query: tuple[P, ...] = ()
    body: tuple[P, ...] = ()
    binary: bool = False
    wait_path: str | None = None
    # When true, `--wait` polls GET on this same path until the status is final.
    wait_self: bool = False
    # Response field that holds a URL a person must open, for example a hosted
    # checkout page. The runner opens the browser for an interactive terminal
    # and always prints the URL.
    link: str | None = None
    # Caller retries for this mutation must carry one stable opaque key. The
    # platform binds it to the authenticated actor and exact request body.
    idempotent: bool = False

class CloudArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn: ...

def collect(args: argparse.Namespace, params: tuple[P, ...]) -> dict[str, Any]: ...
def common_parser(
    group: str, verb_label: str, cmd: Cmd, placeholders: list[str], timeout: int
) -> CloudArgumentParser: ...
def resolve(group: str, tokens: list[str]) -> tuple[Cmd, list[str]] | None: ...
def validate_body(cmd: Cmd, body: dict[str, Any]) -> None: ...

DEFAULT_VERBS: dict[str, str]
GROUP_HELP: dict[str, str]

def administrative_commands(cmd: type[Cmd], param_type: type[P]) -> dict[str, dict[str, Cmd]]: ...
def command_catalog(
    cmd: type[Cmd], param_type: type[P], extra: dict[str, dict[str, Cmd]]
) -> dict[str, dict[str, Cmd]]: ...
def build_parser(group: str, verb_label: str, cmd: Cmd) -> argparse.ArgumentParser: ...
def format_path(cmd: Cmd, args: argparse.Namespace) -> str: ...
def validated_fields(
    cmd: Cmd, args: argparse.Namespace
) -> tuple[dict[str, Any], dict[str, Any]]: ...
