"""
File: api/utils/index_loader.py
Purpose: Loads and caches all four security index JSON files at startup.
         All routes read from these cached lists — no disk reads at query time.
"""

import json
from pathlib import Path
from typing import Any

# Resolve the indexes directory relative to this file
INDEXES_DIR = Path(__file__).resolve().parent.parent.parent / "indexes"

_cache: dict[str, list[dict[str, Any]]] = {}


def _load(scan_type: str) -> list[dict[str, Any]]:
    """Load a single index JSON file into the cache."""
    if scan_type not in _cache:
        index_file = INDEXES_DIR / f"{scan_type}.json"
        if not index_file.exists():
            raise FileNotFoundError(f"Index file not found: {index_file}")
        with open(index_file, "r", encoding="utf-8") as f:
            _cache[scan_type] = json.load(f)
    return _cache[scan_type]


def get_sast() -> list[dict[str, Any]]:
    return _load("sast")


def get_sca() -> list[dict[str, Any]]:
    return _load("sca")


def get_container() -> list[dict[str, Any]]:
    return _load("container")


def get_api_security() -> list[dict[str, Any]]:
    return _load("api_security")


def get_all_loaded() -> list[str]:
    """Returns list of currently cached index names — used by /health endpoint."""
    return list(_cache.keys())


def preload_all() -> None:
    """
    Call this on app startup to load all indexes into cache immediately.
    Ensures startup fails fast if any index file is missing or malformed,
    rather than failing silently at first query time.
    """
    for scan_type in ["sast", "sca", "container", "api_security"]:
        _load(scan_type)