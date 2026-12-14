"""CLI entrypoint for the Python 3.12 AST scanner."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .ast_scanner import scan_python_directory


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    if args and args[0] == "--":
        args = args[1:]

    if len(args) != 1:
        sys.stderr.write("Usage: python -m scanner_py.cli [--] <target_directory>\n")
        return 2

    target = Path(args[0])
    if not target.exists() or not target.is_dir():
        sys.stderr.write("Target directory not found or not a directory\n")
        return 2

    try:
        result = scan_python_directory(str(target))
    except ValueError as exc:
        sys.stderr.write(f"Scan resource limit exceeded: {exc}\n")
        return 3

    sys.stdout.write(json.dumps(result))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
