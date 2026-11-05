"""Merge normalised events from several sources into one UTC-sorted timeline."""
from __future__ import annotations

from .common import fmt_ts, md_table, parse_ts


def merge(*event_lists) -> list[dict]:
    """Flatten and sort events by (timestamp, source, action) for determinism."""
    events: list[dict] = []
    for lst in event_lists:
        events.extend(lst)

    def key(ev):
        try:
            k = parse_ts(ev.get("ts", "")).timestamp()
        except (ValueError, TypeError):
            k = 0.0
        return (k, ev.get("source", ""), ev.get("action", ""))

    return sorted(events, key=key)


def select(events, *, actors=None, src_ips=None, actions=None):
    """Filter helper used by pivots."""
    out = []
    for ev in events:
        if actors is not None and ev.get("actor") not in actors:
            continue
        if src_ips is not None and ev.get("src_ip") not in src_ips:
            continue
        if actions is not None and ev.get("action") not in actions:
            continue
        out.append(ev)
    return out


def render_markdown(events, *, limit=None) -> str:
    """Render a compact Markdown timeline table."""
    rows = []
    for ev in (events[:limit] if limit else events):
        ts = ev.get("ts", "")
        try:
            ts = fmt_ts(parse_ts(ts))
        except (ValueError, TypeError):
            pass
        detail = ev.get("target", "")
        rows.append([ts, ev.get("source", ""), ev.get("action", ""),
                     ev.get("actor", ""), ev.get("src_ip", ""),
                     ev.get("outcome", ""), detail])
    return md_table(
        ["Time (UTC)", "Source", "Action", "Actor", "Src IP", "Outcome", "Target"],
        rows,
    )
