"""Scan files (or stdin) and report secrets by kind and line, never printing the values.

    python -m notion_secret_guard notes.md export/*.md
    cat page.txt | python -m notion_secret_guard
    python -m notion_secret_guard --redact notes.md > notes.clean.md

Exit code 1 if anything was found, 0 otherwise.
"""

from __future__ import annotations

import argparse
import sys

from .redactor import find_secrets, redact


def _line_col(text: str, pos: int):
    line = text.count("\n", 0, pos) + 1
    col = pos - (text.rfind("\n", 0, pos) + 1) + 1
    return line, col


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="notion_secret_guard", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="*", help="files to scan (default: stdin)")
    parser.add_argument("--redact", action="store_true", help="print the cleaned text instead of a report")
    parser.add_argument("--allow-ip", action="append", default=[], help="IP or CIDR to leave visible (repeatable)")
    parser.add_argument("--keep-private-ips", action="store_true", help="leave 10.x / 192.168.x / 172.16-31.x visible")
    args = parser.parse_args(argv)

    opts = dict(allow_ips=args.allow_ip, redact_private_ips=not args.keep_private_ips)
    sources = [(name, open(name, encoding="utf-8", errors="replace").read()) for name in args.files] \
        or [("<stdin>", sys.stdin.read())]

    found_any = False
    for name, text in sources:
        if args.redact:
            result = redact(text, **opts)
            sys.stdout.write(result.text)
            found_any |= result.found
            continue
        for f in find_secrets(text, **opts):
            found_any = True
            line, col = _line_col(text, f.start)
            print(f"{name}:{line}:{col}: {f.kind}")
    if not args.redact and not found_any:
        print("No secrets found.", file=sys.stderr)
    return 1 if found_any else 0


if __name__ == "__main__":
    sys.exit(main())
