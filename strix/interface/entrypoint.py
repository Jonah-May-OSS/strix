"""Dispatch local ticket previews before importing the interactive CLI."""

import sys


def main() -> None:
    if sys.argv[1:2] == ["ticket"]:
        from strix.interface.tickets import run_ticket  # noqa: PLC0415

        sys.exit(run_ticket(sys.argv[2:]))

    from strix.interface.main import main as run_cli  # noqa: PLC0415

    run_cli()


if __name__ == "__main__":
    main()
