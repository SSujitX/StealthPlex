"""Command-line entry point for ``python -m StealthPlex``."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from StealthPlex.install import (
    cmd_status,
    install_browser,
    install_camoucat,
    install_scrapling,
)


def _build_parser() -> argparse.ArgumentParser:
    """Build argument parser for install and status subcommands."""
    parser = argparse.ArgumentParser(
        prog="python -m StealthPlex",
        description="Set up the browser of StealthPlex before the first request needs it.",
    )
    sub = parser.add_subparsers(dest="command")

    install_parser = sub.add_parser("install", help="Set up the browser now.")
    install_parser.add_argument(
        "target",
        nargs="?",
        default="browser",
        help="For experts: camoucat, or scrapling for its own Chromium.",
    )

    sub.add_parser("status", help="Show what is installed.")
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
        if args.target == "browser":
            return install_browser()
        if args.target == "camoucat":
            return install_camoucat()
        if args.target == "scrapling":
            return install_scrapling()
        print(
            f"Error: unknown install target {args.target!r} "
            "(expected nothing, 'camoucat' or 'scrapling')."
        )
        return 1

    print("Error: expected 'install' or 'status'.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
