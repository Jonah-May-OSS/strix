"""Keep the native shell metadata synchronized with the cloud command table.

Run `python -m tests.test_completions` from the checkout to refresh it.
"""

import json
from pathlib import Path

from strix.interface.cloud.spec import DEFAULT_VERBS, SPEC


TABLE = Path(__file__).resolve().parents[1] / "reporting/src/completions/commands.json"


def metadata() -> str:
    commands = []
    for group, verbs in SPEC.items():
        for verb, cmd in verbs.items():
            commands.append(
                {
                    "group": group,
                    "verb": verb,
                    "default": DEFAULT_VERBS.get(group) == verb,
                    "method": cmd.method,
                    "path": cmd.path,
                    "params": [
                        [param.name, param.flag, param.kind] for param in cmd.query + cmd.body
                    ],
                    "binary": cmd.binary,
                    "link": bool(cmd.link),
                    "wait": bool(cmd.wait_self or cmd.wait_path),
                    "idempotent": cmd.idempotent,
                }
            )
    return "[\n" + ",\n".join(json.dumps(row) for row in commands) + "\n]\n"


def test_native_completion_table_matches_cloud_commands() -> None:
    assert TABLE.read_text(encoding="utf-8") == metadata()


if __name__ == "__main__":
    TABLE.write_text(metadata(), encoding="utf-8", newline="\n")
