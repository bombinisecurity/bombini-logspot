#!/usr/bin/env python3
"""Replace real user names in a captured Bombini log or generator script.

A name is replaced wherever it appears as a whole token: in home paths
(`/home/<name>/...`), in runtime directory names (`byobu-<name>-XXXX`) and in command
arguments. A token is delimited by anything that is not a letter or a digit, so the
name `alice` is replaced in `/home/alice/x` but not inside `malice`.

The names are passed on the command line and never stored in the repository.

Usage:
    python3 -I datasets/scripts/anonymize.py INPUT OUTPUT --user NAME [--user NAME ...]

INPUT and OUTPUT may be the same file. The script reports how many replacements it made
per name, and exits with status 1 if a JSON Lines input stops being valid JSON.
"""

import argparse
import json
import re
import sys
from pathlib import Path

DEFAULT_REPLACEMENT = "user"


def anonymize(text: str, names: list[str], replacement: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}

    for name in names:
        pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])")
        text, counts[name] = pattern.subn(lambda _: replacement, text)

    return text, counts


def json_lines_are_valid(text: str) -> bool:
    for line in text.splitlines():
        if not line.strip():
            continue

        try:
            json.loads(line)
        except json.JSONDecodeError:
            return False

    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--user",
        action="append",
        required=True,
        metavar="NAME",
        help="user name to replace (repeatable)",
    )
    parser.add_argument(
        "--replacement",
        default=DEFAULT_REPLACEMENT,
        help=f"replacement token (default: {DEFAULT_REPLACEMENT})",
    )
    args = parser.parse_args(argv)

    if any(not name for name in args.user):
        parser.error("--user must not be empty")

    original = args.input.read_text(encoding="utf-8")
    result, counts = anonymize(original, args.user, args.replacement)

    if json_lines_are_valid(original) and not json_lines_are_valid(result):
        print("error: output is no longer valid JSON Lines", file=sys.stderr)
        return 1

    args.output.write_text(result, encoding="utf-8")

    for name, count in counts.items():
        print(f"{count} replacement(s) for name #{args.user.index(name) + 1}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
