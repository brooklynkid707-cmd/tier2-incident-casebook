"""Shared helpers: paths, timestamp normalisation, defang, IP classification, tables.

These are deliberately dependency-free (standard library only) so the package runs
with nothing but Python + PyYAML.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

# --- repository layout -------------------------------------------------------

PKG_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PKG_ROOT.parent
CASES_DIR = REPO_ROOT / "cases"

CASE_SLUGS = {
    "CASE-01": "CASE-01-m365-bec-aitm",
    "CASE-02": "CASE-02-aws-leaked-key",
    "CASE-03": "CASE-03-linux-webshell",
}

CASE_TITLES = {
    "CASE-01": "Microsoft 365 business email compromise via AiTM phishing",
    "CASE-02": "AWS leaked access key",
    "CASE-03": "Linux web server compromise",
}


def case_dir(case_id: str) -> Path:
    """Return the directory for a case id such as ``CASE-01`` (case-insensitive)."""
    key = case_id.strip().upper()
    if key not in CASE_SLUGS:
        raise ValueError(f"unknown case id {case_id!r}; expected one of {sorted(CASE_SLUGS)}")
    return CASES_DIR / CASE_SLUGS[key]


def all_case_ids() -> list[str]:
    return sorted(CASE_SLUGS)


# --- timestamps --------------------------------------------------------------

_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")


def parse_ts(value: str) -> datetime:
    """Parse an ISO-8601-ish timestamp into a timezone-aware UTC ``datetime``.

    Accepts a trailing ``Z``, an explicit offset, or a naive timestamp (assumed UTC).
    Fractional seconds are tolerated.
    """
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # ``datetime.fromisoformat`` on 3.11+ handles most of these.
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        # fall back: drop fractional seconds / normalise space separator
        s2 = s.replace(" ", "T")
        s2 = re.sub(r"\.\d+", "", s2)
        dt = datetime.fromisoformat(s2)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def fmt_ts(dt: datetime) -> str:
    """Format a ``datetime`` as ``YYYY-MM-DDTHH:MM:SSZ`` in UTC."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- defang ------------------------------------------------------------------

_SCHEME_RE = re.compile(r"\bhttps?://", re.IGNORECASE)


def defang(value: str) -> str:
    """Defang a URL / domain / IP / email so it is inert in a report.

    ``http`` -> ``hxxp``, ``.`` -> ``[.]``, ``@`` -> ``[at]``.  Idempotent-ish:
    already-defanged values are left close to unchanged.
    """
    if value is None:
        return value
    out = _SCHEME_RE.sub(lambda m: m.group(0).lower().replace("http", "hxxp"), value)
    out = out.replace("@", "[at]")
    out = out.replace(".", "[.]")
    return out


def is_defanged(value: str) -> bool:
    """True if the value shows no live scheme, bare dot-in-domain or ``@``."""
    if value is None:
        return True
    if _SCHEME_RE.search(value):
        return False
    if "@" in value:
        return False
    # a live dotted quad / domain has a dot not wrapped in brackets
    stripped = value.replace("[.]", "")
    if re.search(r"[A-Za-z0-9]\.[A-Za-z0-9]", stripped):
        return False
    return True


# --- IP classification -------------------------------------------------------

def classify_ip(addr: str) -> str:
    """Classify an IP string as private/loopback/documentation/public/etc."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "invalid"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    # RFC 5737 documentation ranges are checked before is_private: newer Python
    # marks them "not globally reachable", but for this synthetic data they stand
    # in for routable external addresses, so we label them explicitly.
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        if ip in ipaddress.ip_network(net):
            return "documentation"
    if ip.is_private:
        return "private"
    if ip.is_reserved:
        return "reserved"
    return "public"


def ip_in_ranges(addr: str, ranges: Iterable[str]) -> bool:
    """True if ``addr`` falls in any of the CIDR ``ranges``."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for cidr in ranges:
        try:
            if ip in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


# --- markdown tables ---------------------------------------------------------

def md_table(headers: list[str], rows: list[list[str]]) -> str:
    """Render a GitHub-flavoured Markdown table."""
    def esc(cell: object) -> str:
        return str("" if cell is None else cell).replace("|", r"\|").replace("\n", " ")

    out = ["| " + " | ".join(esc(h) for h in headers) + " |"]
    out.append("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        out.append("| " + " | ".join(esc(c) for c in row) + " |")
    return "\n".join(out)
