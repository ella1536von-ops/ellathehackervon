"""Small shared helpers. No I/O and no network."""

from __future__ import annotations

import re
from datetime import datetime, timezone

URL_RE = re.compile(r"""https?://[^\s"'<>()\[\]]+""", re.IGNORECASE)
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")


def format_ts(moment: datetime) -> str:
    """UTC timestamp with millisecond precision, Z suffix."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    else:
        moment = moment.astimezone(timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def normalize_path(path: str) -> str:
    """Lexical path cleanup. Does not touch the filesystem."""
    if path is None:
        return ""
    text = str(path).strip().replace("\\", "/")
    if not text:
        return ""
    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/" + "/".join(parts)


def normalize_url(url: str) -> str:
    """Lowercase the scheme and host. Drop a single trailing slash."""
    text = str(url).strip().rstrip(".,);]")
    match = re.match(r"(https?://)([^/]+)(.*)", text, re.IGNORECASE)
    if not match:
        return text.lower()
    scheme, host, rest = match.group(1).lower(), match.group(2).lower(), match.group(3)
    if len(rest) > 1 and rest.endswith("/"):
        rest = rest[:-1]
    elif rest == "/":
        rest = ""
    return f"{scheme}{host}{rest}"


def extract_urls(text: str) -> list[str]:
    if not text:
        return []
    found: list[str] = []
    for match in URL_RE.finditer(text):
        found.append(match.group(0).rstrip(".,);]"))
    return found


def strip_zero_width(text: str) -> str:
    return _ZERO_WIDTH_RE.sub("", text or "")


def iter_strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from iter_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from iter_strings(item)
