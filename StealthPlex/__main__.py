"""Command-line entry point for ``python -m StealthPlex``."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from StealthPlex.install import cmd_status, install_camoucat, install_scrapling


def _build_parser() -> argparse.ArgumentParser:
    """Build argument parser for install and status subcommands."""
    parser = argparse.ArgumentParser(
        prog="python -m StealthPlex",
        description="Manage StealthPlex browser engines and check install status.",
    )
    sub = parser.add_subparsers(dest="command")

    install_parser = sub.add_parser("install", help="Install a browser engine explicitly.")
    install_parser.add_argument(
        "target",
        help="Engine to install: camoucat or scrapling.",
    )

    sub.add_parser("status", help="Show install status for all engines.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the StealthPlex CLI and return exit code 0 on success or 1 on error."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        return 0 if code == 0 else 1

    if args.command == "status":
        return cmd_status()
    if args.command == "install":
        if args.target == "camoucat":
            return install_camoucat()
        if args.target == "scrapling":
            return install_scrapling()
        print(
            f"Error: unknown install target {args.target!r} "
            "(expected 'camoucat' or 'scrapling')."
        )
        return 1

    print("Error: expected subcommand 'install <camoucat|scrapling>' or 'status'.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
