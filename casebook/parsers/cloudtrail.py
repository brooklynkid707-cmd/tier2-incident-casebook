"""AWS CloudTrail parser (management + S3 data events).

Input: a JSON object ``{"Records": [...]}`` or a bare array of CloudTrail events.
"""
from __future__ import annotations

from pathlib import Path

from ._util import load_json, rel


def parse_cloudtrail(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    doc = load_json(path)
    records = doc.get("Records", doc) if isinstance(doc, dict) else doc
    out = []
    for idx, r in enumerate(records):
        ui = r.get("userIdentity", {}) or {}
        actor = (
            ui.get("userName")
            or ui.get("arn", "").split("/")[-1]
            or ui.get("principalId", "")
        )
        err = r.get("errorCode", "")
        outcome = "failure" if err else "success"
        ev = event(
            ts=r.get("eventTime", ""),
            source="cloudtrail",
            action=r.get("eventName", ""),
            actor=actor,
            src_ip=r.get("sourceIPAddress", ""),
            target=_target_for(r),
            outcome=outcome,
            raw=r,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["user_agent"] = r.get("userAgent", "")
        ev["access_key_id"] = ui.get("accessKeyId", "")
        ev["event_source"] = r.get("eventSource", "")
        ev["aws_region"] = r.get("awsRegion", "")
        ev["error_code"] = err
        ev["error_message"] = r.get("errorMessage", "")
        ev["request_parameters"] = r.get("requestParameters", {}) or {}
        ev["response_elements"] = r.get("responseElements", {}) or {}
        ev["additional_data"] = r.get("additionalEventData", {}) or {}
        ev["principal_type"] = ui.get("type", "")
        out.append(ev)
    return out


def _target_for(r: dict) -> str:
    name = r.get("eventName", "")
    rp = r.get("requestParameters", {}) or {}
    if name in ("GetObject", "PutObject", "DeleteObject"):
        return f"{rp.get('bucketName', '')}/{rp.get('key', '')}"
    if name in ("ListBucket", "ListObjects"):
        return rp.get("bucketName", "")
    if name in ("CreateUser", "DeleteUser", "CreateAccessKey", "AttachUserPolicy"):
        return rp.get("userName", "")
    if name == "RunInstances":
        return rp.get("instanceType", "ec2")
    return rp.get("bucketName", rp.get("userName", ""))
