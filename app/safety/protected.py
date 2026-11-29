"""Shared, platform-independent protected-path rules."""

from __future__ import annotations

import fnmatch

PROTECTED_RULES: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.env",
    ".git",
    ".gitmodules",
    ".ssh",
    ".aws",
    ".gnupg",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.kdbx",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".pgpass",
    "credentials*",
    "*secret*",
)


def normalize(path: str) -> str:
    """Normalize separators and case without collapsing path segments."""
    return path.replace("\\", "/").strip().casefold()


def is_protected(path: str) -> bool:
    """Return true when any path segment matches a protected-name rule."""
    if not isinstance(path, str):
        return False
    for segment in normalize(path).split("/"):
        if any(fnmatch.fnmatchcase(segment, rule) for rule in PROTECTED_RULES):
            return True
    return False
