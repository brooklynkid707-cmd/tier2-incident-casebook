"""CASE-02 analytics: AWS leaked access key.

Computed from CloudTrail, VPC flow, GuardDuty, the git-exposure record and an
illustrative price table.

Attacker attribution: the leaked key (from the git-exposure record) is used from a
source IP that is NOT the developer's office IP or the CI range.  The set of
(IP, user-agent) pairs that first use the key from outside those ranges defines the
attacker.  The developer's own baseline (office IP, Mac aws-cli UA) and the CI
role are the benign look-alikes that must NOT be flagged.
"""
from __future__ import annotations

from pathlib import Path

from ..analytics import finding, ref
from ..common import parse_ts
from ..iocs import ioc
from ..parsers import (parse_cloudtrail, parse_git_exposure, parse_guardduty,
                       parse_vpcflow)

OFFICE_IP = "198.51.100.10"
CI_RANGE_IPS = {"198.51.100.20"}
KNOWN_GOOD_IPS = {OFFICE_IP} | CI_RANGE_IPS
CUST_BUCKET = "northwind-customer-exports"


def _load(case_root: Path):
    ev = case_root / "evidence"
    import json
    with open(ev / "ec2_price_table.json", "r", encoding="utf-8") as fh:
        prices = json.load(fh)
    return (
        parse_cloudtrail(ev / "cloudtrail.json", case_root),
        parse_vpcflow(ev / "vpc_flow.log", case_root),
        parse_guardduty(ev / "guardduty.json", case_root),
        parse_git_exposure(ev / "git_exposure.json", case_root),
        prices,
    )


def investigate(case_root: Path) -> dict:
    trail, vpc, gd, gitexp, prices = _load(case_root)
    leaked_key = gitexp[0]["exposed_value"] if gitexp else ""

    # Attacker events: use of the leaked key from a non-known-good IP.
    attacker_events = [
        ev for ev in trail
        if ev.get("access_key_id") == leaked_key and ev["src_ip"] not in KNOWN_GOOD_IPS
    ]
    attacker_ips = sorted({ev["src_ip"] for ev in attacker_events})
    attacker_ip_set = set(attacker_ips)
    # all events from attacker IPs (includes rogue-key follow-ups from same IP)
    all_attacker = [ev for ev in trail if ev["src_ip"] in attacker_ip_set]

    findings: dict[str, dict] = {}

    # Q: leaked key + how it leaked
    findings["leaked_key"] = finding(
        "leaked_key", leaked_key, [ref0(gitexp)],
        f"Exposed in public repo {gitexp[0]['target']} ({gitexp[0]['file_path']}).",
    )

    # Q: first malicious API call
    ordered = sorted(all_attacker, key=lambda e: parse_ts(e["ts"]))
    first = ordered[0] if ordered else None
    findings["first_malicious_call"] = finding(
        "first_malicious_call",
        f"{first['action']}@{first['ts']}" if first else "",
        [first["_ref"]] if first else [],
        "Earliest action from an attacker IP using the leaked key.",
    )

    # Q: attacker IPs
    findings["attacker_ips"] = finding(
        "attacker_ips", attacker_ips, [e["_ref"] for e in attacker_events[:3]],
        "Source IPs using the leaked key from outside office/CI ranges.",
    )

    # Q: attacker user agents
    uas = sorted({ev["user_agent"] for ev in all_attacker if ev.get("user_agent")})
    findings["attacker_user_agents"] = finding(
        "attacker_user_agents", uas, [e["_ref"] for e in attacker_events[:2]],
        "User-agent strings seen from attacker IPs.",
    )

    # Q: exfiltrated objects + bytes (successful GetObject from the customer bucket)
    exfil = []
    exfil_ev = []
    total_bytes = 0
    for ev in all_attacker:
        if ev["action"] == "GetObject" and ev["outcome"] == "success":
            rp = ev.get("request_parameters", {})
            if rp.get("bucketName") == CUST_BUCKET:
                exfil.append(f"{rp['bucketName']}/{rp['key']}")
                total_bytes += int(ev.get("additional_data", {}).get("bytesTransferredOut", 0))
                exfil_ev.append(ev)
    findings["exfil_objects"] = finding(
        "exfil_objects", sorted(exfil), [e["_ref"] for e in exfil_ev],
        "Objects read from the customer-data bucket by the attacker.",
    )
    findings["exfil_bytes"] = finding(
        "exfil_bytes", total_bytes, [e["_ref"] for e in exfil_ev],
        "Sum of bytesTransferredOut for attacker GetObject calls.",
    )

    # Q: persistence artifacts (rogue IAM user, access key, admin policy attach)
    persistence = []
    persist_ev = []
    for ev in all_attacker:
        rp = ev.get("request_parameters", {})
        resp = ev.get("response_elements", {})
        if ev["action"] == "CreateUser" and ev["outcome"] == "success":
            persistence.append(f"iam-user:{rp.get('userName', '')}")
            persist_ev.append(ev)
        elif ev["action"] == "CreateAccessKey" and ev["outcome"] == "success":
            akid = resp.get("accessKey", {}).get("accessKeyId", "")
            persistence.append(f"access-key:{akid}")
            persist_ev.append(ev)
        elif ev["action"] == "AttachUserPolicy" and ev["outcome"] == "success":
            persistence.append(
                f"policy:{rp.get('userName', '')}:{rp.get('policyArn', '')}")
            persist_ev.append(ev)
    findings["persistence_artifacts"] = finding(
        "persistence_artifacts", sorted(persistence), [e["_ref"] for e in persist_ev],
        "IAM objects the attacker created/attached; all must be removed.",
    )

    # Q: instances to terminate (RunInstances response) + cost estimate
    instances = []
    inst_ev = []
    instance_type = ""
    launch_ts = ""
    for ev in all_attacker:
        if ev["action"] == "RunInstances" and ev["outcome"] == "success":
            items = ev.get("response_elements", {}).get("instancesSet", {}).get("items", [])
            instances.extend(i["instanceId"] for i in items)
            instance_type = ev.get("request_parameters", {}).get("instanceType", "")
            launch_ts = ev["ts"]
            inst_ev.append(ev)
    findings["instances_to_terminate"] = finding(
        "instances_to_terminate", sorted(instances), [e["_ref"] for e in inst_ev],
        f"GPU instances launched for mining ({instance_type}).",
    )

    # cost: hours derived from GuardDuty last-seen for the mining finding
    cost, hours = _estimate_cost(gd, instance_type, len(instances), launch_ts, prices)
    findings["estimated_cost_usd"] = finding(
        "estimated_cost_usd", cost,
        [g["_ref"] for g in gd if "Crypto" in g.get("finding_type", "")],
        f"{len(instances)} x {instance_type} x {hours}h at the illustrative price "
        f"${prices['prices_usd_per_hour'].get(instance_type)}/h.",
    )

    # Q: mining pool IP (from VPC flow + GuardDuty)
    pool_ips = sorted({
        g["src_ip"] for g in gd if "Crypto" in g.get("finding_type", "") and g["src_ip"]
    })
    pool = pool_ips[0] if pool_ips else ""
    findings["mining_pool_ip"] = finding(
        "mining_pool_ip", pool,
        [g["_ref"] for g in gd if "Crypto" in g.get("finding_type", "")],
        "Mining-pool IP from the GuardDuty crypto finding.",
    )

    # Q: anti-forensics attempts (StopLogging / DeleteTrail) and their outcome
    anti = []
    anti_ev = []
    for ev in all_attacker:
        if ev["action"] in ("StopLogging", "DeleteTrail"):
            anti.append(f"{ev['action']}:{ev['outcome']}")
            anti_ev.append(ev)
    findings["anti_forensics"] = finding(
        "anti_forensics", sorted(anti), [e["_ref"] for e in anti_ev],
        "Logging-tamper attempts; DeleteTrail denied by IAM.",
    )

    # Q: is it over?
    ongoing = bool(persistence or instances)
    findings["ongoing"] = finding(
        "ongoing", ongoing, [e["_ref"] for e in (persist_ev + inst_ev)],
        "Not over: rogue IAM credentials and running instances remain.",
    )

    findings["_meta"] = {
        "iocs": _iocs(attacker_ips, uas, leaked_key, pool, instance_type),
        "attack": _attack_ids(),
        "key_events": ordered,
    }
    return findings


def ref0(gitexp):
    return gitexp[0]["_ref"] if gitexp else {}


def _estimate_cost(gd, instance_type, n_instances, launch_ts, prices):
    last_seen = ""
    for g in gd:
        if "Crypto" in g.get("finding_type", ""):
            last_seen = g["raw"].get("service", {}).get("eventLastSeen", "")
    hours = 0
    if launch_ts and last_seen:
        delta = parse_ts(last_seen) - parse_ts(launch_ts)
        hours = max(1, round(delta.total_seconds() / 3600))
    rate = prices["prices_usd_per_hour"].get(instance_type, 0.0)
    cost = round(n_instances * hours * rate, 2)
    return cost, hours


def _iocs(ips, uas, leaked_key, pool, instance_type):
    out = [ioc("ip", ip, "attacker API source") for ip in ips]
    for ua in uas:
        out.append(ioc("user_agent", ua, "attacker tooling"))
    out.append(ioc("aws_access_key", leaked_key, "leaked developer key (revoke)"))
    if pool:
        out.append(ioc("ip", pool, "crypto-mining pool"))
    return out


def _attack_ids():
    return ["T1552.001", "T1078.004_aws", "T1087.004", "T1580", "T1619",
            "T1530", "T1537", "T1136.003", "T1098.001", "T1496", "T1562.008"]
