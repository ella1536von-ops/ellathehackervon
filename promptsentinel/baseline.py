"""Per-service baseline of paths an agent has already accessed."""

from __future__ import annotations

import json
from pathlib import Path

from promptsentinel.util import normalize_path


class BaselineStore:
    """Read-only set of known paths, keyed by service name.

    A path absent from the service's set is first-seen. The store does not
    write itself: promoting a path is a separate operator action, so a
    detection run stays repeatable.
    """

    def __init__(self, paths_by_service: dict[str, set[str]]):
        self._paths = paths_by_service

    @classmethod
    def load(cls, path: str | Path) -> "BaselineStore":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("baseline file must be a JSON object of service -> paths")
        parsed: dict[str, set[str]] = {}
        for service, paths in raw.items():
            if not isinstance(paths, list):
                raise ValueError(f"baseline for {service} must be a list of paths")
            parsed[str(service)] = {normalize_path(item) for item in paths}
        return cls(parsed)

    @classmethod
    def from_mapping(cls, mapping: dict[str, list[str]]) -> "BaselineStore":
        return cls({service: {normalize_path(p) for p in paths} for service, paths in mapping.items()})

    def has_seen(self, service: str, path: str) -> bool:
        return normalize_path(path) in self._paths.get(service, set())

    def services(self) -> list[str]:
        return sorted(self._paths)
