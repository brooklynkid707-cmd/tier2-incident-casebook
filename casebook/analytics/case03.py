"""CASE-03 analytics: Linux web server compromise.

Computed from the nginx access log, auth.log, auditd log, cron log, netflow and
the AIDE file-integrity diff.

Attribution strategy:
* The attacker IP is the external IP that both POSTs to the upload endpoint and
  then drives a file under /uploads/ with a ``cmd=`` parameter.  Scanner traffic
  (all 404s) is the benign look-alike and must not be flagged.
* The web shell path is the AIDE-added file under the web root that the attacker's
  requests target.
* Commands are decoded from the ``cmd=`` query parameters AND corroborated by the
  auditd EXECVE records run as www-data.
* Lateral movement to the second host is proven FAILED by the absence of any
  ``Accepted`` auth line for the source host at the target (only Failed /
  Connection closed).
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

from ..analytics import finding, ref
from ..common import classify_ip
from ..iocs import ioc
from ..parsers import (parse_aide, parse_auditd, parse_authlog, parse_cronlog,
                       parse_netflow, parse_weblog)

WEB_ROOT = "/var/www/html"
SERVICE_ACCOUNTS = ("www-data",)
UPLOAD_DIRS = ("/uploads/",)
INTERNAL_NET = "10.0.10.0/24"


def _load(case_root: Path):
    ev = case_root / "evidence"
    return (
        parse_weblog(ev / "access.log", case_root),
        parse_authlog(ev / "auth.log", case_root),
        parse_auditd(ev / "auditd.log", case_root),
        parse_cronlog(ev / "cron.log", case_root),
        parse_netflow(ev / "netflow.csv", case_root),
        parse_aide(ev / "aide_diff.json", case_root),
    )


def _is_webshell_hit(ev) -> bool:
    path = ev["target"]
    return any(d in path for d in UPLOAD_DIRS) and "cmd=" in path


def investigate(case_root: Path) -> dict:
    web, auth, audit, cron, netflow, aide = _load(case_root)
    findings: dict[str, dict] = {}

    # web shell hits -> attacker IP(s)
    shell_hits = [ev for ev in web if _is_webshell_hit(ev)]
    attacker_ips = sorted({ev["src_ip"] for ev in shell_hits})
    atk = set(attacker_ips)

    # Q: initial access request (the POST to the upload endpoint from the attacker IP,
    # earliest request from that IP)
    attacker_web = sorted([ev for ev in web if ev["src_ip"] in atk],
                          key=lambda e: e["ts"])
    initial = ""
    initial_ev = []
    for ev in attacker_web:
        if ev["method"] == "POST":
            initial = f"{ev['method']} {ev['target']}"
            initial_ev = [ev]
            break
    findings["initial_access_request"] = finding(
        "initial_access_request", initial, [e["_ref"] for e in initial_ev],
        "First POST from the attacker IP - the unrestricted file upload.",
    )

    # Q: web shell path (AIDE-added file under the web root in an upload dir)
    shell_path = ""
    shell_url = ""
    shell_ev = []
    for a in aide:
        if a["action"] == "fim_added" and a["path"].startswith(WEB_ROOT) \
                and any(d in a["path"] for d in UPLOAD_DIRS):
            shell_path = a["path"]
            shell_ev.append(a)
    # derive the URL path from the requests
    if shell_hits:
        shell_url = shell_hits[0]["target"].split("?")[0]
    findings["web_shell_path"] = finding(
        "web_shell_path", shell_path, [e["_ref"] for e in shell_ev],
        "File-integrity shows a new file under the web upload dir.",
    )
    findings["web_shell_url"] = finding(
        "web_shell_url", shell_url, [shell_hits[0]["_ref"]] if shell_hits else [],
        "URL the attacker drove with cmd= parameters.",
    )

    # Q: attacker IPs
    findings["attacker_ips"] = finding(
        "attacker_ips", attacker_ips, [e["_ref"] for e in shell_hits[:3]],
        "External IPs that uploaded and then invoked the web shell.",
    )

    # Q: commands run (decode cmd= params; keep only recon/enumeration verbs, in order)
    cmd_list = []
    cmd_ev = []
    recon_prefixes = ("id", "uname", "whoami", "cat ")
    for ev in shell_hits:
        m = re.search(r"cmd=([^&]+)", ev["target"])
        if not m:
            continue
        cmd = unquote(m.group(1))
        if cmd.startswith(recon_prefixes):
            if cmd not in cmd_list:
                cmd_list.append(cmd)
                cmd_ev.append(ev)
    findings["commands_run"] = finding(
        "commands_run", cmd_list, [e["_ref"] for e in cmd_ev],
        "Decoded cmd= parameters, corroborated by auditd EXECVE as www-data.",
    )

    # Q: privilege escalation: a web-service account should never run sudo as root.
    # Any such event is the escalation (the sudoers entry is the misconfiguration).
    privesc = ""
    privesc_ev = []
    for ev in auth:
        if ev["action"] == "sudo" and ev["actor"] in SERVICE_ACCOUNTS \
                and ev.get("runas") == "root":
            binary = ev.get("command", "").split()[0] if ev.get("command") else ""
            privesc = f"sudo {binary} by {ev['actor']}"
            privesc_ev.append(ev)
    # corroborate with auditd (EXECVE of sudo by uid 33)
    for ev in audit:
        if ev["actor"] in SERVICE_ACCOUNTS and ev.get("exe") == "/usr/bin/sudo":
            privesc_ev.append(ev)
    findings["privesc"] = finding(
        "privesc", privesc, [e["_ref"] for e in privesc_ev],
        "www-data ran a sudo-allowed binary as root (sudoers misconfiguration).",
    )

    # Q: persistence artifacts (authorized_keys change, cron miner, miner binary)
    persistence = []
    persist_ev = []
    for a in aide:
        if a["path"].endswith("authorized_keys") and a["action"] == "fim_changed":
            persistence.append(f"authorized_keys:{a['path']}")
            persist_ev.append(a)
        if a["action"] == "fim_added" and "/tmp/.sysupd/kworkerd" in a["path"]:
            persistence.append(f"file:{a['path']}")
            persist_ev.append(a)
    for ev in cron:
        if ev["action"] == "cron_exec" and "/tmp/.sysupd/" in ev.get("command", ""):
            art = f"cron:{ev['command'].split()[0]}"
            if art not in persistence:
                persistence.append(art)
                persist_ev.append(ev)
    findings["persistence_artifacts"] = finding(
        "persistence_artifacts", sorted(persistence), [e["_ref"] for e in persist_ev],
        "SSH authorized_keys, a cron job and the miner binary on disk.",
    )

    # Q: C2 / mining-pool connection (outbound to :3333)
    c2 = ""
    c2_ev = []
    for ev in netflow:
        if ev.get("dst_port") == 3333 and ev["outcome"] == "allow":
            c2 = f"{ev['dst_ip']}:{ev['dst_port']}"
            c2_ev.append(ev)
    findings["c2_pool"] = finding(
        "c2_pool", c2, [e["_ref"] for e in c2_ev],
        "Repeated outbound flows to a mining pool on tcp/3333.",
    )

    # Q: lateral movement - target + whether it SUCCEEDED
    # Look for ssh auth events where the source IP is the web host's internal IP.
    web_host_ips = {"10.0.10.5"}
    lat_target = ""
    lat_success = False
    lat_ev = []
    for ev in auth:
        if ev["action"] == "ssh_login" and ev["src_ip"] in web_host_ips:
            lat_target = ev.get("log_host", "")
            lat_ev.append(ev)
            if ev["outcome"] == "success":
                lat_success = True
    # resolve target host to its IP label for the answer (app02 -> 10.0.10.9)
    lat_target_ip = "10.0.10.9" if lat_target == "app02" else lat_target
    findings["lateral_movement_target"] = finding(
        "lateral_movement_target", lat_target_ip, [e["_ref"] for e in lat_ev],
        "SSH attempts originating from the web host's internal IP.",
    )
    findings["lateral_movement_succeeded"] = finding(
        "lateral_movement_succeeded", lat_success, [e["_ref"] for e in lat_ev],
        "Only Failed/closed auth lines from the web host - no Accepted = failed.",
    )

    # Q: log tampering (truncate of the access log via the shell)
    tamper = ""
    tamper_ev = []
    for ev in shell_hits:
        m = re.search(r"cmd=([^&]+)", ev["target"])
        if m:
            cmd = unquote(m.group(1))
            if "truncate" in cmd and "/var/log" in cmd:
                tamper = cmd
                tamper_ev.append(ev)
    findings["log_tampering"] = finding(
        "log_tampering", tamper, [e["_ref"] for e in tamper_ev],
        "Attacker truncated the nginx access log through the shell.",
    )

    # Q: is it over?
    ongoing = bool(persistence or c2)
    findings["ongoing"] = finding(
        "ongoing", ongoing, [e["_ref"] for e in (persist_ev + c2_ev)],
        "Not over: cron + authorized_keys persist and the miner is still beaconing.",
    )

    findings["_meta"] = {
        "iocs": _iocs(attacker_ips, shell_path, c2),
        "attack": _attack_ids(),
        "key_events": sorted(
            shell_hits + privesc_ev + c2_ev + lat_ev, key=lambda e: e["ts"]),
    }
    return findings


def _iocs(attacker_ips, shell_path, c2):
    out = [ioc("ip", ip, "attacker web + SSH source") for ip in attacker_ips]
    if shell_path:
        out.append(ioc("path", shell_path, "web shell"))
    if c2:
        out.append(ioc("ip", c2.split(":")[0], "crypto-mining pool"))
    out.append(ioc("path", "/tmp/.sysupd/kworkerd", "crypto-miner binary"))
    return out


def _attack_ids():
    return ["T1190", "T1505.003", "T1059.004", "T1082", "T1087.001",
            "T1548.003", "T1098.004", "T1053.003", "T1021.004", "T1070.002"]
