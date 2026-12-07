"""In-memory credential-leak firewall and deterministic multi-agent memory digest validator.

Pure stdlib, zero side effects (no file I/O, network calls, or logging):

- Blocks raw credentials, tokens, private keys, JWTs, auth headers, and URL-embedded passwords
  before agent briefs enter shared memory.
- Defends against common obfuscation tricks via two-pass URL percent-decoding, NFKC Unicode
  normalization, and invisible format-character stripping.
- Prevents placeholder prefix bypasses (e.g. ``Token: <redacted> actual_value`` is rejected).
- Rejects Unicode bidi/control spoofing (e.g. RTL overrides, NUL bytes, U+2028/U+2029) and
  enforces strict line, character, and UTF-8 byte limits.
- Aggregates deterministic rolling 7-day multi-agent digests that explicitly record missing
  participants and always emit ``status="pending"`` for human-in-the-loop promotion.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta
import re
from typing import Any, Mapping, Sequence
from unicodedata import category, normalize
from urllib.parse import unquote


DEFAULT_MAX_LINES = 15
DEFAULT_MAX_CHARS = 1800
DEFAULT_MAX_BYTES = 16_384
WEEK_LENGTH = 7

_DATE_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ROLE_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_CRLF = re.compile(r"\r\n")
_UNSUPPORTED_LINE_BREAKS = frozenset(("\u2028", "\u2029"))

# Standalone high-confidence token and key markers.
_ALWAYS_SENSITIVE = re.compile(
    r"-----\s*BEGIN(?:\s+[A-Z0-9-]+){0,4}\s+PRIVATE\s+KEY\s*-----"
    r"|\b(?:gh[pousr]_|github_pat_|sk-(?:proj-)?|xai-|xox[baprs]-|AKIA)"
    r"[A-Z0-9_\-]{16,}"
    r"|\beyJ[A-Z0-9_-]{9,}\.[A-Z0-9_-]{10,}\.[A-Z0-9_-]{10,}\b"
    r"|\b(?:Bearer|Basic)[ \t]+[A-Z0-9+/=_-]{20,}"
    r"|\b[a-z][a-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@",
    re.IGNORECASE,
)

# Labeled secret/credential assignments (e.g. "api_key = ...", "Cookie: ...").
_LABELED_VALUE = re.compile(
    r"(?<![\w])(?:app[_. -]*(?:secret|id)|secret[_. -]*id|(?:client|consumer)[_. -]*secret|"
    r"(?:api|private|access|secret|signature|signing)[_. -]*key|"
    r"access[_. -]*key[_. -]*id|key[_. -]*secret|password|passwd|pwd|passphrase|"
    r"(?:set[_. -]*)?cookie|authorization|(?:session|access|refresh|auth|bearer)"
    r"[_. -]*(?:token|id)|token|credential)[\"'`]*[ \t]*(?:=|:)[ \t]*",
    re.IGNORECASE,
)

_REDACTED_ONLY = re.compile(
    r'(?:"|\x27|`)?(?:<redacted>|\[redacted\]|\*{3,})(?:"|\x27|`)?',
    re.IGNORECASE,
)


class GuardError(ValueError):
    """Stable machine-readable error code without echoing untrusted input or matched secrets."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class MemoryGuardConfig:
    """Validation limits and roster configuration for multi-agent digests."""

    roles: tuple[str, ...]
    max_lines: int = DEFAULT_MAX_LINES
    max_chars: int = DEFAULT_MAX_CHARS
    max_bytes: int = DEFAULT_MAX_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.roles, tuple) or not self.roles or len(self.roles) > 32:
            raise GuardError("roles_invalid")
        seen: set[str] = set()
        for role in self.roles:
            if type(role) is not str or not _ROLE_PATTERN.fullmatch(role) or role in seen:
                raise GuardError("roles_invalid")
            seen.add(role)
        if type(self.max_lines) is not int or not 1 <= self.max_lines <= 200:
            raise GuardError("config_invalid")
        if type(self.max_chars) is not int or not 1 <= self.max_chars <= 32_768:
            raise GuardError("config_invalid")
        if type(self.max_bytes) is not int or not 1 <= self.max_bytes <= 65_536:
            raise GuardError("config_invalid")


@dataclass(frozen=True, slots=True)
class AgentBrief:
    role: str
    lines: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DayDigest:
    date: str
    briefs: tuple[AgentBrief, ...]
    missing: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class WeeklyDigest:
    start: str
    end: str
    days: tuple[DayDigest, ...]
    submitted: int
    missing: int
    status: str = field(default="pending", init=False)


def _security_view(text: str) -> str:
    """Normalize text for secret inspection: two-pass URL unquote, NFKC, and Cf stripping."""
    view = text
    for _ in range(2):
        view = unquote(view, encoding="utf-8", errors="replace")
    return "".join(ch for ch in normalize("NFKC", view) if category(ch) != "Cf")


def _has_credential(text: str) -> bool:
    view = _security_view(text)
    if _ALWAYS_SENSITIVE.search(view):
        return True
    for match in _LABELED_VALUE.finditer(view):
        key_end = match.end()
        next_lines = view[key_end:].split("\n", 2)
        value = next_lines[0].strip()
        if not value and len(next_lines) > 1:
            value = next_lines[1].strip()
        if value and not _REDACTED_ONLY.fullmatch(value):
            return True
    return False


def check_brief(
    text: Any,
    *,
    max_lines: int = DEFAULT_MAX_LINES,
    max_chars: int = DEFAULT_MAX_CHARS,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[str, ...]:
    """Validate and trim a single agent brief, failing closed on any secret or spoofing hazard."""
    if type(text) is not str:
        raise GuardError("brief_type")
    if len(text) > max_bytes:
        raise GuardError("brief_bytes")
    try:
        byte_size = len(text.encode("utf-8"))
    except UnicodeError:
        raise GuardError("brief_encoding") from None
    if byte_size > max_bytes:
        raise GuardError("brief_bytes")

    normalized = _CRLF.sub("\n", text)
    if _has_credential(normalized):
        raise GuardError("credential_possible")
    if any(ch in _UNSUPPORTED_LINE_BREAKS for ch in normalized):
        raise GuardError("brief_line_separator")
    if any(category(ch) in ("Cc", "Cf") and ch not in ("\n", "\t") for ch in normalized):
        raise GuardError("brief_control")

    normalized = normalized.removesuffix("\n")
    rows = normalized.split("\n")
    if len(rows) > max_lines:
        raise GuardError("brief_lines")
    if len(normalized) > max_chars:
        raise GuardError("brief_chars")

    output = tuple(line.strip() for line in rows if line.strip())
    if not output:
        raise GuardError("brief_empty")
    return output


def _parse_date(value: Any) -> date:
    if type(value) is not str or not _DATE_PATTERN.fullmatch(value):
        raise GuardError("invalid_date")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise GuardError("invalid_date") from None


def build_weekly_digest(
    end_date: str,
    daily_reports: Mapping[str, Mapping[str, str]],
    config: MemoryGuardConfig,
) -> WeeklyDigest:
    """Aggregate a deterministic 7-day rolling digest ending on ``end_date``.

    Missing role entries are explicitly listed in ``DayDigest.missing`` rather than fabricated.
    Any malformed date, unknown role, or suspected credential fails closed for the entire batch.
    """
    if not isinstance(config, MemoryGuardConfig):
        raise GuardError("config_invalid")
    end = _parse_date(end_date)
    try:
        start = end - timedelta(days=WEEK_LENGTH - 1)
    except OverflowError:
        raise GuardError("invalid_date_window") from None

    if type(daily_reports) is not dict or len(daily_reports) > WEEK_LENGTH:
        raise GuardError("dates_invalid")

    dates = tuple((start + timedelta(days=offset)).isoformat() for offset in range(WEEK_LENGTH))
    role_set = frozenset(config.roles)

    for day, roster in daily_reports.items():
        _parse_date(day)
        if day not in dates:
            raise GuardError("date_outside_window")
        if type(roster) is not dict or len(roster) > len(config.roles):
            raise GuardError("roster_invalid")
        if any(type(role) is not str or role not in role_set for role in roster):
            raise GuardError("role_invalid")

    days: list[DayDigest] = []
    submitted = 0
    for day in dates:
        roster = daily_reports.get(day, {})
        briefs = tuple(
            AgentBrief(
                role,
                check_brief(
                    roster[role],
                    max_lines=config.max_lines,
                    max_chars=config.max_chars,
                    max_bytes=config.max_bytes,
                ),
            )
            for role in config.roles
            if role in roster
        )
        missing = tuple(role for role in config.roles if role not in roster)
        days.append(DayDigest(day, briefs, missing))
        submitted += len(briefs)

    total_slots = WEEK_LENGTH * len(config.roles)
    return WeeklyDigest(dates[0], dates[-1], tuple(days), submitted, total_slots - submitted)
