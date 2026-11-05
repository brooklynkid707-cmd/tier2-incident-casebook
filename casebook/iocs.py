"""IOC collection and defanging for reports.

An IOC is a small dict ``{"type", "value", "context"}``.  The report renders them
defanged via :func:`casebook.common.defang`.
"""
from __future__ import annotations

from .common import classify_ip, defang, md_table


def ioc(kind: str, value: str, context: str = "") -> dict:
    return {"type": kind, "value": value, "context": context}


def dedupe(iocs) -> list[dict]:
    """De-duplicate IOCs on (type, value), merging contexts, stable order."""
    seen: dict[tuple, dict] = {}
    order: list[tuple] = []
    for i in iocs:
        key = (i["type"], i["value"])
        if key not in seen:
            seen[key] = {"type": i["type"], "value": i["value"],
                         "context": i.get("context", "")}
            order.append(key)
        elif i.get("context") and i["context"] not in seen[key]["context"]:
            ctx = seen[key]["context"]
            seen[key]["context"] = f"{ctx}; {i['context']}" if ctx else i["context"]
    return [seen[k] for k in order]


def render_table(iocs) -> str:
    rows = []
    for i in dedupe(iocs):
        val = i["value"]
        cls = ""
        if i["type"] in ("ip", "ipv4", "src_ip"):
            cls = classify_ip(val)
        rows.append([i["type"], defang(val), cls, i.get("context", "")])
    return md_table(["Type", "Indicator (defanged)", "Class", "Context"], rows)
