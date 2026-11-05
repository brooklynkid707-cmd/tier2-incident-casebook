"""Source parsers: normalise each evidence source into a common event dict.

A normalised event is a plain ``dict`` with these keys:

    ts       str   UTC ISO-8601 timestamp (``...Z``)
    source   str   source name, e.g. "entra", "ual", "cloudtrail"
    actor    str   the principal / user responsible ("" if unknown)
    src_ip   str   source IP ("" if not applicable)
    action   str   normalised action verb, e.g. "signin", "GetObject"
    target   str   object acted on (mailbox, bucket/key, path, host)
    outcome  str   "success" | "failure" | "" | source-specific
    raw      obj   the original record (dict) or raw line (str)
    _ref     dict  {"file": <evidence-relative path>, "index": <record index>}

Keeping the raw record and a reference lets every analytic finding cite the exact
evidence line it was computed from.  Individual parsers add extra keys (e.g.
``session_id``, ``bytes``, ``command``) that the per-case analytics rely on.
"""
from __future__ import annotations


def event(ts, source, action, *, actor="", src_ip="", target="", outcome="",
          raw=None, ref=None):
    """Build a normalised event dict with a stable key order."""
    return {
        "ts": ts,
        "source": source,
        "actor": actor or "",
        "src_ip": src_ip or "",
        "action": action,
        "target": target or "",
        "outcome": outcome or "",
        "raw": raw if raw is not None else {},
        "_ref": ref if ref is not None else {},
    }


from .entra import parse_entra_signins  # noqa: E402
from .ual import parse_ual  # noqa: E402
from .messagetrace import parse_message_trace  # noqa: E402
from .proxylog import parse_proxylog  # noqa: E402
from .cloudtrail import parse_cloudtrail  # noqa: E402
from .vpcflow import parse_vpcflow  # noqa: E402
from .guardduty import parse_guardduty  # noqa: E402
from .gitexposure import parse_git_exposure  # noqa: E402
from .weblog import parse_weblog  # noqa: E402
from .authlog import parse_authlog  # noqa: E402
from .auditd import parse_auditd  # noqa: E402
from .cronlog import parse_cronlog  # noqa: E402
from .netflow import parse_netflow  # noqa: E402
from .aide import parse_aide  # noqa: E402

__all__ = [
    "event",
    "parse_entra_signins",
    "parse_ual",
    "parse_message_trace",
    "parse_proxylog",
    "parse_cloudtrail",
    "parse_vpcflow",
    "parse_guardduty",
    "parse_git_exposure",
    "parse_weblog",
    "parse_authlog",
    "parse_auditd",
    "parse_cronlog",
    "parse_netflow",
    "parse_aide",
]
