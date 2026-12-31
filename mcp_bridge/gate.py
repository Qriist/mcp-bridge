"""Gate — the allowlist and the near-miss diagnostic.

Design (settled 2026-12-31, user rulings):
- Literal strict `==` at every lookup site. The tool name is an address
  point; "md_write " is not "md_write". Zero normalizing for acceptance.
- Near-miss hint: report-only. On a miss, report whether an obvious variant
  WOULD have matched. Nothing is corrected; nothing proceeds. The hint is
  diagnostic text only and never changes an outcome.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional


class GateError(RuntimeError):
    """Fail-closed: a name that is not in the allowlist."""


def load_allowlist(path: Path) -> list[str]:
    """Load the allowlist: a JSON array of exact tool name strings, stored
    verbatim from tools/list. The file witnesses the server's own words,
    not a transcription of them."""
    p = Path(path)
    if not p.is_file():
        raise GateError(f"allowlist file not found: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise GateError(f"allowlist file {p} is not valid JSON: {e}") from e
    if not isinstance(data, list):
        raise GateError(
            f"allowlist file {p} must contain a JSON array of strings, "
            f"got {type(data).__name__}")
    for i, item in enumerate(data):
        if not isinstance(item, str):
            raise GateError(
                f"allowlist file {p} entry {i} is not a string: {item!r}")
    return data


def check_name(allowlist: list[str], name: object) -> None:
    """Literal strict `==` gate. Raises GateError naming the exact offending
    value, with a report-only near-miss hint when one is obvious.

    The decision path contains NO normalization code: a bare == against the
    stored set. The near-miss scan is strictly diagnostic — it runs only
    after the strict gate has already failed, and its result is never used
    to accept anything.
    """
    if not isinstance(name, str):
        raise GateError(f"tool name must be a string, got {type(name).__name__}: {name!r}")

    # The gate: exact, literal, no normalization.
    if name in allowlist:
        return

    # Miss. Report-only near-miss diagnostic.
    hint = _near_miss_hint(allowlist, name)
    msg = (f"tool name {name!r} is not in the allowlist — refusing to guess"
           f" or route around it")
    if hint:
        msg += f"; note: {hint}"
    raise GateError(msg)


def _near_miss_hint(allowlist: list[str], name: str) -> Optional[str]:
    """Report-only: does an obvious variant of `name` match an allowlisted
    name? Never alters the outcome — the strict gate has already failed and
    this is diagnostic text for the halt message."""
    # Trailing/leading whitespace.
    stripped = name.strip()
    if stripped != name and stripped in allowlist:
        return f"trailing/leading whitespace — {stripped!r} would match"
    # Case.
    lowered = name.lower()
    for allowed in allowlist:
        if allowed.lower() == lowered and allowed != name:
            return f"case — {allowed!r} would match"
    # Invisible characters (zero-width spaces, BOM, etc.).
    cleaned = _strip_invisible(name)
    if cleaned != name and cleaned in allowlist:
        return f"invisible characters — {cleaned!r} would match"
    return None


_INVISIBLE = {
    "\u200b",  # zero-width space
    "\u200c",  # zero-width non-joiner
    "\u200d",  # zero-width joiner
    "\ufeff",  # BOM / zero-width no-break space
    "\u2060",  # word joiner
}


def _strip_invisible(s: str) -> str:
    return "".join(ch for ch in s if ch not in _INVISIBLE)