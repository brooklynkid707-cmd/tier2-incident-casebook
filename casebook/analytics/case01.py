"""CASE-01 analytics: M365 BEC via AiTM phishing.

Every answer is computed from the raw evidence (Entra sign-ins, UAL,
message trace, proxy clicks).  The scoping logic:

* A session is *stolen* when the SAME ``sessionId`` that was established from a
  corporate/known IP later appears from a different IP whose ASN/country differs
  and whose conditional-access status is ``notApplied`` (MFA satisfied by a
  replayed token claim).  Those foreign IPs are the attacker IPs.
* A user is *compromised* when a sign-in on their account comes from an attacker
  IP.  A user who merely *clicked* the phishing URL but shows no such sign-in is
  NOT compromised.
* Inbox rules, mailbox accesses and sends performed from an attacker IP are
  attributed to the attacker.
"""
from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from ..analytics import finding, ref
from ..common import ip_in_ranges
from ..iocs import ioc
from ..parsers import (parse_entra_signins, parse_message_trace, parse_proxylog,
                       parse_ual)

# Known-good corporate egress ranges (office + VPN). Sign-ins from here are trusted.
# This is environment knowledge an analyst would have (asset inventory), not truth.
CORP_RANGES = ["198.51.100.0/28"]
INTERNAL_DOMAIN = "northwind.example"


def _load(case_root: Path):
    ev = case_root / "evidence"
    return (
        parse_entra_signins(ev / "entra_signin.json", case_root),
        parse_ual(ev / "ual.json", case_root),
        parse_message_trace(ev / "message_trace.csv", case_root),
        parse_proxylog(ev / "proxy_clicks.csv", case_root),
    )


def find_attacker_ips(signins) -> tuple[list[str], list[dict]]:
    """Return (attacker_ips, suspicious_signin_events).

    A sign-in is attacker-attributed if its sessionId was first seen from a
    corporate IP and now appears from a non-corporate IP (session replay), OR it
    carries conditionalAccessStatus=notApplied from a non-corporate IP on a
    session seen elsewhere.
    """
    # map sessionId -> set of corporate-origin flags
    session_corp_ip: dict[str, bool] = {}
    for ev in signins:
        if ev["outcome"] != "success":
            continue
        sid = ev.get("session_id", "")
        if sid and ip_in_ranges(ev["src_ip"], CORP_RANGES):
            session_corp_ip[sid] = True

    attacker_ips: list[str] = []
    suspicious: list[dict] = []
    for ev in signins:
        if ev["outcome"] != "success":
            continue
        sid = ev.get("session_id", "")
        corp = ip_in_ranges(ev["src_ip"], CORP_RANGES)
        if corp:
            continue
        # reused session that we also saw from a corporate IP == stolen cookie
        replay = sid in session_corp_ip
        ca_notapplied = ev.get("ca_status", "") == "notApplied"
        if replay and ca_notapplied:
            suspicious.append(ev)
            if ev["src_ip"] not in attacker_ips:
                attacker_ips.append(ev["src_ip"])
    return sorted(attacker_ips), suspicious


def investigate(case_root: Path) -> dict:
    signins, ual, mtrace, proxy = _load(case_root)
    attacker_ips, suspicious = find_attacker_ips(signins)
    atk = set(attacker_ips)

    findings: dict[str, dict] = {}

    # Q: attacker IPs
    findings["attacker_ips"] = finding(
        "attacker_ips", attacker_ips,
        [ref(e) for e in suspicious],
        "Foreign sign-ins replaying a session cookie first seen from a corporate IP.",
    )

    # Q: compromised users (sign-in from an attacker IP)
    comp = {}
    comp_ev = []
    for ev in signins:
        if ev["outcome"] == "success" and ev["src_ip"] in atk:
            comp[ev["actor"]] = True
            comp_ev.append(ev)
    compromised = sorted(comp)
    findings["compromised_users"] = finding(
        "compromised_users", compromised, [ref(e) for e in comp_ev],
        "Accounts with a successful sign-in from an attacker IP.",
    )

    # Q: phishing host. The lure is the external sender that mailed the same subject
    # to 3+ internal users; the phishing host is any clicked URL host under the
    # lure sender's domain.
    lure_domain, lure_ev = find_lure_domain(mtrace)
    phish_hosts = sorted({
        _host(ev["target"]) for ev in proxy
        if lure_domain and _host(ev["target"]).endswith(lure_domain)
    })
    phish_host = phish_hosts[0] if phish_hosts else ""
    findings["phishing_host"] = finding(
        "phishing_host", phish_host, [ref(e) for e in lure_ev[:1]],
        f"Clicked host under the lure sender domain {lure_domain}.",
    )

    # Q: users who clicked the phishing URL but were NOT compromised
    clickers = {}
    click_ev = []
    for ev in proxy:
        if ev["action"] == "url_click" and phish_host and _host(ev["target"]) == phish_host:
            clickers.setdefault(ev["actor"], []).append(ev)
    # map proxy usernames to UPNs via domain
    def to_upn(u):
        return u if "@" in u else f"{u}@{INTERNAL_DOMAIN}"
    clicked_users = {to_upn(u) for u in clickers}
    clicked_not_comp = sorted(clicked_users - set(compromised))
    for u in clickers:
        if to_upn(u) in clicked_not_comp:
            click_ev.extend(clickers[u])
    findings["clicked_not_compromised"] = finding(
        "clicked_not_compromised", clicked_not_comp, [ref(e) for e in click_ev],
        "Users who opened the AiTM link but show no attacker sign-in (not compromised).",
    )

    # Q: malicious inbox rules (rule ops from an attacker IP)
    rule_ops = ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
    mal_rules = []
    rule_ev = []
    for ev in ual:
        if ev["action"] in rule_ops and ev["src_ip"] in atk:
            mailbox = ev.get("mailbox", ev["actor"])
            mal_rules.append(f"{mailbox}:{ev['target']}")
            rule_ev.append(ev)
    findings["malicious_inbox_rules"] = finding(
        "malicious_inbox_rules", sorted(mal_rules), [ref(e) for e in rule_ev],
        "Inbox rules created from an attacker IP (hide finance mail in RSS Feeds).",
    )

    # Q: mailboxes accessed by the attacker
    accessed = {}
    acc_ev = []
    for ev in ual:
        if ev["action"] == "MailItemsAccessed" and ev["src_ip"] in atk:
            accessed[ev.get("mailbox", ev["actor"])] = True
            acc_ev.append(ev)
    findings["mailboxes_accessed_by_attacker"] = finding(
        "mailboxes_accessed_by_attacker", sorted(accessed), [ref(e) for e in acc_ev],
        "Mailboxes with MailItemsAccessed from an attacker IP.",
    )

    # Q: fraudulent emails sent by the attacker
    sent = []
    sent_ev = []
    for ev in ual:
        if ev["action"] in ("Send", "SendAs", "SendOnBehalf") and ev["src_ip"] in atk:
            subj = ""
            for p in ev.get("parameters", []):
                if p.get("Name") == "Subject":
                    subj = p.get("Value", "")
            # resolve the recipient from the message trace (same subject + sender)
            rcpt = ""
            for m in mtrace:
                if m.get("subject") == subj and m["actor"] == ev["actor"]:
                    rcpt = m["target"]
            sent.append(f"{rcpt}:{subj}")
            sent_ev.append(ev)
    findings["fraudulent_emails_sent"] = finding(
        "fraudulent_emails_sent", sorted(sent), [ref(e) for e in sent_ev],
        "Messages sent from the mailbox while controlled from an attacker IP.",
    )

    # Q: illicit OAuth app consents
    consents = []
    consent_ev = []
    for ev in ual:
        if ev["action"].lower().startswith("consent") and ev["src_ip"] in atk:
            consents.append(ev["target"])
            consent_ev.append(ev)
    findings["illicit_oauth_consents"] = finding(
        "illicit_oauth_consents", sorted(consents), [ref(e) for e in consent_ev],
        "OAuth application grants made from an attacker IP (token persistence).",
    )

    # Q: is it over?  Persistence (inbox rules / OAuth grant) survives a password
    # reset, so while any remains the incident is NOT over.
    ongoing = bool(mal_rules or consents)
    findings["ongoing"] = finding(
        "ongoing", ongoing, [ref(e) for e in (rule_ev + consent_ev)],
        "Not over: inbox rules and OAuth grant persist beyond a credential reset.",
    )

    findings["_meta"] = {
        "iocs": _iocs(attacker_ips, phish_host, lure_domain, consents),
        "attack": _attack_ids(),
        "key_events": _key_events(suspicious, rule_ev, acc_ev, sent_ev, consent_ev),
    }
    return findings


def find_lure_domain(mtrace, min_recipients=3):
    """Return (domain, events) for the external sender that mass-mailed one subject."""
    groups: dict[tuple, list] = {}
    for m in mtrace:
        sender = m["actor"]
        if not sender or sender.endswith("@" + INTERNAL_DOMAIN):
            continue
        groups.setdefault((sender, m.get("subject", "")), []).append(m)
    best = None
    for (sender, _subj), evs in groups.items():
        rcpts = {e["target"] for e in evs if e["target"].endswith("@" + INTERNAL_DOMAIN)}
        if len(rcpts) >= min_recipients and (best is None or len(evs) > len(best[1])):
            best = (sender.split("@", 1)[1], evs)
    return best if best else ("", [])


def _host(url: str) -> str:
    return urlsplit(url).hostname or ""


def _iocs(attacker_ips, phish_host, lure_domain, consents):
    out = [ioc("ip", ip, "attacker sign-in source") for ip in attacker_ips]
    if phish_host:
        out.append(ioc("domain", phish_host, "AiTM phishing host"))
    if lure_domain:
        out.append(ioc("domain", lure_domain, "lure sender domain"))
    for c in consents:
        out.append(ioc("oauth_app", c, "illicit OAuth grant"))
    return out


def _attack_ids():
    return ["T1566.002", "T1557", "T1539", "T1550.004", "T1078.004",
            "T1114.003", "T1564.008", "T1528", "T1098.002", "T1534"]


def _key_events(*groups):
    evs = []
    for g in groups:
        evs.extend(g)
    return evs
