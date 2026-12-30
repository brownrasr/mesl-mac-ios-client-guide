#!/usr/bin/env python3
"""Validate the local MESL Stash override without third-party packages."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FILE = ROOT / "profiles" / "stash_mesl_override.yaml"
TOP_KEY = re.compile(r"^[A-Za-z0-9_-]+:\s*.*$")
KEY_LINE = re.compile(r"^[A-Za-z0-9_-]+:\s*.*$")


class CheckError(ValueError):
    pass


def load_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise CheckError(f"file not found: {path}") from exc
    except UnicodeDecodeError as exc:
        raise CheckError(f"file is not valid UTF-8: {path}") from exc


def strip_comment(line: str) -> str:
    quoted = False
    quote_char = ""
    for index, char in enumerate(line):
        if char in ("'", '"'):
            if not quoted:
                quoted = True
                quote_char = char
            elif char == quote_char:
                quoted = False
        elif char == "#" and not quoted and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def basic_syntax(text: str) -> list[str]:
    if not text.strip():
        raise CheckError("YAML file is empty")
    if "\x00" in text:
        raise CheckError("YAML file contains a NUL byte")
    if "\t" in text:
        raise CheckError("tabs are not allowed for YAML indentation")

    content = [strip_comment(line).rstrip() for line in text.splitlines()]
    for number, line in enumerate(content, start=1):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent % 2:
            raise CheckError(f"line {number}: indentation must use two spaces")
        body = line[indent:]
        if body.startswith("-"):
            if body == "-" or body.startswith("- "):
                continue
            raise CheckError(f"line {number}: malformed list item")
        if indent == 0 and not TOP_KEY.match(body):
            raise CheckError(f"line {number}: expected a top-level mapping key")
        if not KEY_LINE.match(body):
            raise CheckError(f"line {number}: expected a mapping key")
    return content


def top_level_value(lines: list[str], key: str) -> str:
    prefix = f"{key}:"
    for line in lines:
        if line.startswith(prefix):
            return line[len(prefix):].strip()
    raise CheckError(f"missing top-level field: {key}")


def section_lines(lines: list[str], key: str) -> list[tuple[int, str]]:
    start = None
    for index, line in enumerate(lines):
        if line == f"{key}:" or line.startswith(f"{key}: "):
            start = index + 1
            break
    if start is None:
        raise CheckError(f"missing section: {key}")

    result: list[tuple[int, str]] = []
    for index in range(start, len(lines)):
        line = lines[index]
        if line and not line.startswith(" "):
            break
        if line.strip():
            indent = len(line) - len(line.lstrip(" "))
            result.append((indent, line.strip()))
    if not result:
        raise CheckError(f"section has no content: {key}")
    return result


def check_rules(lines: list[str], group_names: set[str]) -> None:
    rules = section_lines(lines, "rules")
    valid_targets = group_names | {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
    matched = False
    for indent, line in rules:
        if indent != 2 or not line.startswith("- "):
            raise CheckError("rules must be a two-space-indented list")
        value = line[2:].strip().strip("'\"")
        parts = [part.strip() for part in value.split(",")]
        if len(parts) < 2 or any(not part for part in parts):
            raise CheckError(f"malformed rule: {value}")
        if matched:
            raise CheckError("MATCH must be the final rule")
        if parts[0].upper() == "MATCH":
            if len(parts) != 2:
                raise CheckError("MATCH requires exactly one target")
            target = parts[1]
            matched = True
        else:
            target = parts[2] if parts[0].upper() == "IP-CIDR" and len(parts) >= 4 else parts[2] if len(parts) >= 3 else ""
        if target not in valid_targets:
            raise CheckError(f"rule references an unknown policy: {value}")
    if not matched:
        raise CheckError("rules must end with a MATCH rule")


def check_proxy_groups(lines: list[str]) -> set[str]:
    groups = section_lines(lines, "proxy-groups")
    names: set[str] = set()
    for indent, line in groups:
        if indent == 2 and line.startswith("- name:"):
            name = line.split(":", 1)[1].strip().strip("'\"")
            if not name:
                raise CheckError("proxy group name is empty")
            if name in names:
                raise CheckError(f"duplicate proxy group: {name}")
            names.add(name)
    if not names:
        raise CheckError("proxy-groups must define at least one named group")
    return names


def check_dns(lines: list[str]) -> None:
    dns = section_lines(lines, "dns")
    fields = {line.split(":", 1)[0] for indent, line in dns if indent == 2 and ":" in line}
    required = {"enable", "nameserver", "fallback"}
    missing = required - fields
    if missing:
        raise CheckError(f"dns is missing fields: {', '.join(sorted(missing))}")


def validate(path: Path) -> None:
    text = load_text(path)
    lines = basic_syntax(text)
    top_level_value(lines, "name")
    mode = top_level_value(lines, "mode")
    if mode not in {"rule", "global", "direct"}:
        raise CheckError(f"unsupported mode: {mode}")
    check_dns(lines)
    groups = check_proxy_groups(lines)
    check_rules(lines, groups)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check a local Stash/Clash override fragment.")
    parser.add_argument("--file", type=Path, default=DEFAULT_FILE, help="YAML file to check")
    args = parser.parse_args(argv)
    try:
        validate(args.file)
    except CheckError as exc:
        print(f"check failed: {exc}", file=sys.stderr)
        return 1
    print(f"check passed: {args.file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
