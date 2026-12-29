"""Minimal glob matching for vaultseam excludes."""

from __future__ import annotations

import fnmatch


def path_matches(rel_path: str, patterns) -> bool:
    """Match a relative POSIX path or its basename against glob patterns.

    ``dir/**`` matches the directory itself and everything under it. ``*.log``
    matches by basename at any depth.
    """
    if not patterns:
        return False
    basename = rel_path.rsplit("/", 1)[-1]
    for raw in patterns:
        pattern = raw.strip()
        if not pattern:
            continue
        if pattern.endswith("/**"):
            prefix = pattern[:-3]
            if rel_path == prefix or rel_path.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(rel_path, pattern) or fnmatch.fnmatch(basename, pattern):
            return True
    return False
