#!/usr/bin/env python3
"""Deterministic synthetic-evidence generator for the three casebook investigations.

Run ``python scripts/generate_evidence.py`` to (re)write every ``evidence/`` file
and every ``ground_truth.json`` under ``cases/``.  The output is fully
deterministic (no randomness, no clock reads), so the committed data can be
reproduced byte-for-byte - a property the test-suite asserts.

All data is SYNTHETIC. IPs use RFC 5737 documentation ranges / RFC 1918 internal
ranges; domains use ``.example``; the victim is the fictional "Northwind
Logistics" (``northwind.example``). Fake AWS keys use the AWS-documented literal
word EXAMPLE. No working exploit code appears anywhere - attacker activity is
described only as log evidence.
"""
from __future__ import annotations

import csv
import io
import json
import math
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CASES = REPO / "cases"

C01 = CASES / "CASE-01-m365-bec-aitm"
C02 = CASES / "CASE-02-aws-leaked-key"
C03 = CASES / "CASE-03-linux-webshell"


# --------------------------------------------------------------------------- #
# small writers
# --------------------------------------------------------------------------- #
def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not text.endswith("\n"):
        text += "\n"
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def write_csv(path: Path, header: list[str], rows: list[list]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow(r)
    write_text(path, buf.getvalue())


# =========================================================================== #
# CASE-01  Microsoft 365 BEC via AiTM phishing
# =========================================================================== #
DOM = "northwind.example"

CORP_RANGES = ["198.51.100.0/28"]          # office + VPN egress (known good)
CORP_OFFICE = "198.51.100.5"
CORP_VPN = "198.51.100.8"
ATTACKER_IP_1 = "203.0.113.66"             # reuses mrivera's session
ATTACKER_IP_2 = "203.0.113.91"             # reuses dkhan's session
TRAVEL_IP = "192.0.2.40"                   # legit travel (Germany) - benign
PHISH_HOST = "account-verify.northwind-sso.example"
PHISH_URL = f"https://{PHISH_HOST}/auth/logon?id=NW8841"


def _signin(ts, upn, ip, session, country, asn, *, error=0, mfa=True,
            ca="success", client="Browser", browser="Edge 120", os_="Windows 10",
            risk="none", app="Office 365 Exchange Online"):
    return {
        "createdDateTime": ts,
        "userPrincipalName": upn,
        "ipAddress": ip,
        "sessionId": session,
        "autonomousSystemNumber": asn,
        "appDisplayName": app,
        "clientAppUsed": client,
        "authenticationRequirement": "multiFactorAuthentication" if mfa else "singleFactorAuthentication",
        "conditionalAccessStatus": ca,
        "riskLevelDuringSignIn": risk,
        "location": {"countryOrRegion": country, "city": ""},
        "deviceDetail": {"browser": browser, "operatingSystem": os_},
        "status": {"errorCode": error, "failureReason": "" if error == 0 else "Invalid credentials"},
    }


def gen_case01_entra():
    r = []
    # --- legitimate baseline sign-ins (corp IPs) ---
    r.append(_signin("2026-10-19T07:58:12Z", f"mrivera@{DOM}", CORP_OFFICE, "s-mri-7788", "US", 64500))
    r.append(_signin("2026-10-19T08:05:40Z", f"dkhan@{DOM}", CORP_VPN, "s-dkh-2211", "US", 64500))
    r.append(_signin("2026-10-19T08:12:03Z", f"jlee@{DOM}", CORP_OFFICE, "s-jle-5566", "US", 64500))
    r.append(_signin("2026-10-19T08:20:55Z", f"swright@{DOM}", CORP_OFFICE, "s-swr-3344", "US", 64500))
    r.append(_signin("2026-10-19T08:31:10Z", f"tosei@{DOM}", CORP_VPN, "s-tos-9900", "US", 64500))
    # benign legit travel: admin signs in from Germany, interactive MFA, NEW session
    r.append(_signin("2026-10-19T09:02:00Z", f"pkoirala@{DOM}", TRAVEL_IP, "s-pko-6621",
                     "DE", 64520, ca="success", risk="none"))
    # a benign failed sign-in (user typo) from corp
    r.append(_signin("2026-10-19T09:14:00Z", f"swright@{DOM}", CORP_OFFICE, "s-swr-3345",
                     "US", 64500, error=50126, mfa=False))
    # --- attacker session replays (stolen cookie, same sessionId, foreign ASN) ---
    # MFA requirement present but satisfied via token claim: conditionalAccessStatus notApplied
    r.append(_signin("2026-10-19T09:48:33Z", f"mrivera@{DOM}", ATTACKER_IP_1, "s-mri-7788",
                     "NG", 64510, ca="notApplied", client="Browser", browser="Chrome 118",
                     os_="Linux", risk="high"))
    r.append(_signin("2026-10-19T10:11:27Z", f"dkhan@{DOM}", ATTACKER_IP_2, "s-dkh-2211",
                     "NG", 64510, ca="notApplied", client="Browser", browser="Chrome 118",
                     os_="Linux", risk="high"))
    # attacker refreshes mrivera session again later from same IP
    r.append(_signin("2026-10-19T12:40:09Z", f"mrivera@{DOM}", ATTACKER_IP_1, "s-mri-7788",
                     "NG", 64510, ca="notApplied", client="Browser", browser="Chrome 118",
                     os_="Linux", risk="high"))
    return r


def _ual(ts, op, user, ip, *, result="Succeeded", params=None, mailbox=None,
         folders=None, workload="Exchange"):
    data = {
        "CreationTime": ts,
        "Operation": op,
        "UserId": user,
        "ClientIP": ip,
        "ResultStatus": result,
        "Workload": workload,
    }
    if params is not None:
        data["Parameters"] = params
    if mailbox is not None:
        data["MailboxOwnerUPN"] = mailbox
    if folders is not None:
        data["Folders"] = folders
    return {
        "CreationTime": ts,
        "Operation": op,
        "UserId": user,
        "ClientIP": ip,
        "Workload": workload,
        "AuditData": data,
    }


def gen_case01_ual():
    r = []
    mri = f"mrivera@{DOM}"
    dkh = f"dkhan@{DOM}"
    jle = f"jlee@{DOM}"
    # benign: jlee creates a legitimate newsletter filter from corp IP
    r.append(_ual("2026-10-19T08:40:00Z", "New-InboxRule", jle, CORP_OFFICE,
                  params=[{"Name": "Name", "Value": "Newsletters"},
                          {"Name": "SubjectContainsWords", "Value": "newsletter;digest"},
                          {"Name": "MoveToFolder", "Value": "News"},
                          {"Name": "MarkAsRead", "Value": "False"}],
                  mailbox=jle))
    # attacker creates malicious hidden rule in mrivera mailbox from attacker IP
    r.append(_ual("2026-10-19T09:52:10Z", "New-InboxRule", mri, ATTACKER_IP_1,
                  params=[{"Name": "Name", "Value": "."},
                          {"Name": "BodyContainsWords", "Value": "invoice;payment;wire;bank;remittance"},
                          {"Name": "MoveToFolder", "Value": "RSS Feeds"},
                          {"Name": "MarkAsRead", "Value": "True"},
                          {"Name": "StopProcessingRules", "Value": "True"}],
                  mailbox=mri))
    # attacker reads finance threads in mrivera mailbox
    for ts in ("2026-10-19T09:54:00Z", "2026-10-19T09:58:30Z", "2026-10-19T12:41:00Z"):
        r.append(_ual(ts, "MailItemsAccessed", mri, ATTACKER_IP_1,
                      mailbox=mri, folders=["Inbox", "Sent Items", "Finance"]))
    # legit MailItemsAccessed from corp (noise)
    r.append(_ual("2026-10-19T10:05:00Z", "MailItemsAccessed", mri, CORP_OFFICE,
                  mailbox=mri, folders=["Inbox"]))
    # attacker creates rule + reads dkhan mailbox
    r.append(_ual("2026-10-19T10:13:40Z", "New-InboxRule", dkh, ATTACKER_IP_2,
                  params=[{"Name": "Name", "Value": "RSS"},
                          {"Name": "BodyContainsWords", "Value": "invoice;payment;wire"},
                          {"Name": "MoveToFolder", "Value": "RSS Feeds"},
                          {"Name": "MarkAsRead", "Value": "True"}],
                  mailbox=dkh))
    r.append(_ual("2026-10-19T10:16:00Z", "MailItemsAccessed", dkh, ATTACKER_IP_2,
                  mailbox=dkh, folders=["Inbox", "Finance"]))
    # attacker illicit OAuth app consent (persistence) from attacker IP
    r.append(_ual("2026-10-19T10:22:00Z", "Consent to application", mri, ATTACKER_IP_1,
                  params=[{"Name": "AppDisplayName", "Value": "MailSync Pro"},
                          {"Name": "ConsentType", "Value": "Principal"}]))
    # attacker sends fraudulent bank-detail-change email to vendor from attacker IP
    r.append(_ual("2026-10-19T10:28:45Z", "Send", mri, ATTACKER_IP_1,
                  params=[{"Name": "Subject", "Value": "Updated remittance details - account change"}],
                  mailbox=mri))
    # legit Send from corp (noise)
    r.append(_ual("2026-10-19T11:30:00Z", "Send", mri, CORP_OFFICE,
                  params=[{"Name": "Subject", "Value": "Re: Q3 close checklist"}],
                  mailbox=mri))
    return r


def gen_case01_message_trace():
    header = ["Received", "SenderAddress", "RecipientAddress", "Subject", "Status", "FromIP", "MessageId"]
    rows = []
    # inbound phishing lure to the five users
    lure_subject = "Review: shared finance document pending your approval"
    for ts, rcpt in [
        ("2026-10-19T07:40:00Z", f"mrivera@{DOM}"),
        ("2026-10-19T07:40:02Z", f"dkhan@{DOM}"),
        ("2026-10-19T07:40:04Z", f"jlee@{DOM}"),
        ("2026-10-19T07:40:06Z", f"swright@{DOM}"),
        ("2026-10-19T07:40:08Z", f"tosei@{DOM}"),
        ("2026-10-19T07:40:10Z", f"agomez@{DOM}"),   # delivered but never clicked
    ]:
        rows.append([ts, "docs@northwind-sso.example", rcpt, lure_subject,
                     "Delivered", "203.0.113.66", f"<lure-{rcpt.split('@')[0]}@northwind-sso.example>"])
    # benign normal mail
    rows.append(["2026-10-19T08:50:00Z", "payroll@corp.example", f"swright@{DOM}",
                 "October payslip", "Delivered", "198.51.100.5", "<pay-1@corp.example>"])
    # fraudulent outbound from mrivera (sent by attacker) to the vendor contact
    rows.append(["2026-10-19T10:28:46Z", f"mrivera@{DOM}", "ap@globex-vendor.example",
                 "Updated remittance details - account change", "Delivered",
                 "203.0.113.66", "<bec-vendor-1@northwind.example>"])
    return header, rows


def gen_case01_proxy():
    header = ["ts", "user", "src_ip", "url", "action", "category", "bytes"]
    rows = []
    # five users click the AiTM link; the two compromised also POST credentials
    clicks = [
        ("2026-10-19T07:45:10Z", "mrivera", "10.20.5.31", "GET"),
        ("2026-10-19T07:45:40Z", "mrivera", "10.20.5.31", "POST"),
        ("2026-10-19T07:47:02Z", "dkhan", "10.20.5.44", "GET"),
        ("2026-10-19T07:47:33Z", "dkhan", "10.20.5.44", "POST"),
        ("2026-10-19T07:50:21Z", "jlee", "10.20.5.52", "GET"),      # clicked, no creds
        ("2026-10-19T07:55:48Z", "swright", "10.20.5.60", "GET"),   # clicked, no creds
        ("2026-10-19T08:03:17Z", "tosei", "10.20.6.12", "GET"),     # clicked, no creds
    ]
    for ts, user, ip, method in clicks:
        rows.append([ts, user, ip, PHISH_URL, "allow", "newly-registered", 2048 if method == "GET" else 760])
    # benign browsing noise to the real Microsoft login + general web
    rows.append(["2026-10-19T08:10:00Z", "agomez", "10.20.5.80",
                 "https://login.microsoftonline.com/common/oauth2", "allow", "business", 1500])
    rows.append(["2026-10-19T08:12:00Z", "pkoirala", "10.20.9.9",
                 "https://news.example/finance", "allow", "news", 3200])
    rows.append(["2026-10-19T08:30:00Z", "jlee", "10.20.5.52",
                 "https://sharepoint.northwind.example/sites/finance", "allow", "business", 4100])
    return header, rows


def gen_case01():
    entra = gen_case01_entra()
    ual = gen_case01_ual()
    mt_header, mt_rows = gen_case01_message_trace()
    px_header, px_rows = gen_case01_proxy()
    write_json(C01 / "evidence" / "entra_signin.json", entra)
    write_json(C01 / "evidence" / "ual.json", ual)
    write_csv(C01 / "evidence" / "message_trace.csv", mt_header, mt_rows)
    write_csv(C01 / "evidence" / "proxy_clicks.csv", px_header, px_rows)

    gt = {
        "case_id": "CASE-01",
        "title": "Microsoft 365 business email compromise via AiTM phishing",
        "compromised_users": sorted([f"mrivera@{DOM}", f"dkhan@{DOM}"]),
        "clicked_not_compromised": sorted([f"jlee@{DOM}", f"swright@{DOM}", f"tosei@{DOM}"]),
        "attacker_ips": sorted([ATTACKER_IP_1, ATTACKER_IP_2]),
        "malicious_inbox_rules": sorted([f"mrivera@{DOM}:.", f"dkhan@{DOM}:RSS"]),
        "mailboxes_accessed_by_attacker": sorted([f"mrivera@{DOM}", f"dkhan@{DOM}"]),
        "fraudulent_emails_sent": ["ap@globex-vendor.example:Updated remittance details - account change"],
        "illicit_oauth_consents": ["MailSync Pro"],
        "phishing_host": PHISH_HOST,
        # "not over": attacker retains access via the OAuth grant + inbox rules,
        # which survive a password reset, so persistence_present -> True.
        "ongoing": True,
    }
    write_json(C01 / "ground_truth.json", gt)


# =========================================================================== #
# CASE-02  AWS leaked access key
# =========================================================================== #
ACCOUNT = "111122223333"
LEAKED_KEY = "AKIAEXAMPLEDEVKEY001"      # contains the AWS-documented word EXAMPLE
ATTACKER_KEY2 = "AKIAEXAMPLEPERSIST01"   # key the attacker creates for the rogue user
DEV_USER = "dev-jchen"
OFFICE_IP = "198.51.100.10"
CI_IP = "198.51.100.20"
ATTACKER_IP_AWS = "203.0.113.200"
ATTACKER_UA = "Boto3/1.26.0 Python/3.9.2 Linux/5.4.0 Botocore/1.29.0"
DEV_UA = "aws-cli/2.15.0 Python/3.11.6 Darwin/22.6.0 exec-env/CLI"
CI_UA = "aws-sdk-go/1.44.300 (go1.20; linux; amd64)"
CUST_BUCKET = "northwind-customer-exports"
EXFIL_OBJECTS = [
    ("exports/customers_2026Q3.csv.gz", 48213990),
    ("exports/customers_pii_full.csv.gz", 91500120),
    ("exports/payment_tokens.json", 1820044),
]
GPU_TYPE = "p3.16xlarge"
GPU_REGION = "ap-south-1"
GPU_INSTANCE_IDS = ["i-0ab11110examplea1", "i-0ab11110exampleb2",
                    "i-0ab11110examplec3", "i-0ab11110exampled4"]
RUN_INSTANCES_TS = "2026-09-30T06:50:00Z"
GD_LASTSEEN_TS = "2026-09-30T14:50:00Z"   # 8h after launch


def _ct(ts, name, *, user=DEV_USER, ip=OFFICE_IP, ua=DEV_UA, key=LEAKED_KEY,
        region="us-east-1", source="iam.amazonaws.com", error="", errmsg="",
        req=None, resp=None, add=None, utype="IAMUser", arn=None):
    ui = {"type": utype, "userName": user, "accessKeyId": key}
    if arn:
        ui["arn"] = arn
    rec = {
        "eventTime": ts,
        "eventName": name,
        "eventSource": source,
        "awsRegion": region,
        "sourceIPAddress": ip,
        "userAgent": ua,
        "userIdentity": ui,
        "recipientAccountId": ACCOUNT,
    }
    if error:
        rec["errorCode"] = error
        rec["errorMessage"] = errmsg or error
    if req is not None:
        rec["requestParameters"] = req
    if resp is not None:
        rec["responseElements"] = resp
    if add is not None:
        rec["additionalEventData"] = add
    return rec


def gen_case02_cloudtrail():
    r = []
    # --- benign developer baseline from office ---
    r.append(_ct("2026-09-30T05:30:00Z", "GetCallerIdentity", ip=OFFICE_IP,
                 source="sts.amazonaws.com", region="us-east-1"))
    r.append(_ct("2026-09-30T05:31:10Z", "ListBuckets", ip=OFFICE_IP, source="s3.amazonaws.com"))
    r.append(_ct("2026-09-30T05:32:40Z", "GetObject", ip=OFFICE_IP, source="s3.amazonaws.com",
                 req={"bucketName": "northwind-build-artifacts", "key": "ci/app-1.2.3.tar.gz"},
                 add={"bytesTransferredOut": 10244}))
    # --- benign CI role deploy ---
    r.append(_ct("2026-09-30T05:45:00Z", "AssumeRole", user="ci-deployer", ip=CI_IP, ua=CI_UA,
                 utype="AssumedRole", source="sts.amazonaws.com",
                 arn=f"arn:aws:iam::{ACCOUNT}:role/ci-deployer"))
    r.append(_ct("2026-09-30T05:46:00Z", "PutObject", user="ci-deployer", ip=CI_IP, ua=CI_UA,
                 utype="AssumedRole", source="s3.amazonaws.com",
                 req={"bucketName": "northwind-build-artifacts", "key": "releases/app-1.2.3/app.js"},
                 add={"bytesTransferredIn": 88211}))

    # --- ATTACKER: first malicious call (recon with leaked key from new IP) ---
    r.append(_ct("2026-09-30T06:14:22Z", "GetCallerIdentity", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 source="sts.amazonaws.com", region="us-east-1"))
    # enumeration (some AccessDenied noise)
    r.append(_ct("2026-09-30T06:15:05Z", "ListBuckets", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 source="s3.amazonaws.com"))
    r.append(_ct("2026-09-30T06:15:40Z", "ListUsers", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA))
    r.append(_ct("2026-09-30T06:16:02Z", "DescribeInstances", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 source="ec2.amazonaws.com", region="us-east-1",
                 error="Client.UnauthorizedOperation",
                 errmsg="You are not authorized to perform this operation"))
    r.append(_ct("2026-09-30T06:16:55Z", "GetBucketAcl", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 source="s3.amazonaws.com", req={"bucketName": CUST_BUCKET}))
    r.append(_ct("2026-09-30T06:17:30Z", "ListObjects", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 source="s3.amazonaws.com", req={"bucketName": CUST_BUCKET}))
    # --- S3 exfiltration ---
    for i, (key, nbytes) in enumerate(EXFIL_OBJECTS):
        r.append(_ct(f"2026-09-30T06:2{i}:10Z", "GetObject", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                     source="s3.amazonaws.com",
                     req={"bucketName": CUST_BUCKET, "key": key},
                     add={"bytesTransferredOut": nbytes}))
    # a denied GetObject on a bucket the key can't reach (noise)
    r.append(_ct("2026-09-30T06:24:00Z", "GetObject", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 source="s3.amazonaws.com", req={"bucketName": "northwind-hr-private", "key": "salaries.xlsx"},
                 error="AccessDenied", errmsg="Access Denied"))
    # --- persistence: rogue IAM user, access key, admin policy ---
    r.append(_ct("2026-09-30T06:30:00Z", "CreateUser", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 req={"userName": "support-svc"},
                 resp={"user": {"userName": "support-svc", "userId": "AIDAEXAMPLESUPPORT01"}}))
    r.append(_ct("2026-09-30T06:30:30Z", "CreateAccessKey", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 req={"userName": "support-svc"},
                 resp={"accessKey": {"userName": "support-svc", "accessKeyId": ATTACKER_KEY2,
                                     "status": "Active"}}))
    r.append(_ct("2026-09-30T06:31:10Z", "AttachUserPolicy", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 req={"userName": "support-svc",
                      "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
    # --- crypto-mining: RunInstances (large GPU) in unused region ---
    r.append(_ct(RUN_INSTANCES_TS, "RunInstances", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 source="ec2.amazonaws.com", region=GPU_REGION,
                 req={"instanceType": GPU_TYPE, "minCount": 4, "maxCount": 4,
                      "imageId": "ami-0exampleminer01"},
                 resp={"instancesSet": {"items": [{"instanceId": iid} for iid in GPU_INSTANCE_IDS]}}))
    # --- anti-forensics: StopLogging succeeds, DeleteTrail denied ---
    r.append(_ct("2026-09-30T07:05:00Z", "StopLogging", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 source="cloudtrail.amazonaws.com", region="us-east-1",
                 req={"name": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/org-trail"}))
    r.append(_ct("2026-09-30T07:05:30Z", "DeleteTrail", ip=ATTACKER_IP_AWS, ua=ATTACKER_UA,
                 source="cloudtrail.amazonaws.com", region="us-east-1",
                 error="AccessDenied", errmsg="not authorized to perform: cloudtrail:DeleteTrail",
                 req={"name": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/org-trail"}))
    return r


def gen_case02_vpcflow():
    # header + flows: exfil out, miner outbound to pool, plus benign traffic
    lines = ["version account-id interface-id srcaddr dstaddr srcport dstport "
             "protocol packets bytes start end action log-status"]

    def flow(src, dst, sport, dport, nbytes, start, action="ACCEPT"):
        return (f"2 {ACCOUNT} eni-0example {src} {dst} {sport} {dport} 6 "
                f"{max(1, nbytes // 1400)} {nbytes} {start} {start + 60} {action} OK")

    base = 1759212000  # 2026-09-30T06:00:00Z
    # benign internal
    lines.append(flow("10.0.2.15", "10.0.2.1", 51000, 443, 20000, base + 60))
    # GPU miner instances -> mining pool on documentation IP
    pool = "203.0.113.77"
    for i, iid_ip in enumerate(["10.0.9.11", "10.0.9.12", "10.0.9.13", "10.0.9.14"]):
        lines.append(flow(iid_ip, pool, 40000 + i, 3333, 512000, base + 3600 + i))
    # exfil egress to attacker IP (large out)
    lines.append(flow("10.0.1.50", ATTACKER_IP_AWS, 49000, 443, 141534154, base + 1300))
    return "\n".join(lines)


def gen_case02_guardduty():
    return [
        {
            "type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom",
            "severity": 8.0,
            "title": "API GetCallerIdentity was invoked from a known malicious IP address.",
            "createdAt": "2026-09-30T06:18:00Z",
            "resource": {"accessKeyDetails": {"userName": DEV_USER, "accessKeyId": LEAKED_KEY}},
            "service": {"eventFirstSeen": "2026-09-30T06:14:22Z", "eventLastSeen": "2026-09-30T06:31:10Z",
                        "action": {"awsApiCallAction": {"remoteIpDetails":
                                   {"ipAddressV4": ATTACKER_IP_AWS, "country": {"countryName": "Nigeria"}}}}},
        },
        {
            "type": "Exfiltration:S3/ObjectRead.Unusual",
            "severity": 8.0,
            "title": "Unusual volume of S3 object reads from customer-data bucket.",
            "createdAt": "2026-09-30T06:35:00Z",
            "resource": {"accessKeyDetails": {"userName": DEV_USER, "accessKeyId": LEAKED_KEY}},
            "service": {"eventFirstSeen": "2026-09-30T06:20:10Z", "eventLastSeen": "2026-09-30T06:22:10Z",
                        "action": {"awsApiCallAction": {"remoteIpDetails":
                                   {"ipAddressV4": ATTACKER_IP_AWS, "country": {"countryName": "Nigeria"}}}}},
        },
        {
            "type": "CryptoCurrency:EC2/BitcoinTool.B",
            "severity": 8.5,
            "title": "EC2 instances communicating with a cryptocurrency mining pool.",
            "createdAt": "2026-09-30T07:10:00Z",
            "resource": {"accessKeyDetails": {"userName": "support-svc", "accessKeyId": ATTACKER_KEY2}},
            "service": {"eventFirstSeen": RUN_INSTANCES_TS, "eventLastSeen": GD_LASTSEEN_TS,
                        "action": {"awsApiCallAction": {"remoteIpDetails":
                                   {"ipAddressV4": "203.0.113.77", "country": {"countryName": "Nigeria"}}}}},
        },
    ]


def gen_case02_git_exposure():
    return [{
        "committed_at": "2026-09-27T22:14:00Z",
        "author": "jchen",
        "repo": "jchen/nw-deploy-scripts",
        "visibility": "public",
        "file_path": "scripts/deploy.sh",
        "secret_type": "aws_access_key_id",
        "exposed_value": LEAKED_KEY,
        "commit": "a1b2c3d4e5f6",
        "detected_by": "github-secret-scanning",
    }]


def gen_case02_price_table():
    return {
        "_note": "ILLUSTRATIVE on-demand prices (USD/hour), synthetic, not current AWS pricing.",
        "region": GPU_REGION,
        "prices_usd_per_hour": {
            "p3.2xlarge": 3.06,
            "p3.8xlarge": 12.24,
            "p3.16xlarge": 24.48,
            "g5.12xlarge": 5.672,
        },
    }


def gen_case02():
    write_json(C02 / "evidence" / "cloudtrail.json", {"Records": gen_case02_cloudtrail()})
    write_text(C02 / "evidence" / "vpc_flow.log", gen_case02_vpcflow())
    write_json(C02 / "evidence" / "guardduty.json", gen_case02_guardduty())
    write_json(C02 / "evidence" / "git_exposure.json", gen_case02_git_exposure())
    write_json(C02 / "evidence" / "ec2_price_table.json", gen_case02_price_table())

    hours = 8
    cost = round(len(GPU_INSTANCE_IDS) * hours * 24.48, 2)
    gt = {
        "case_id": "CASE-02",
        "title": "AWS leaked access key",
        "leaked_key": LEAKED_KEY,
        "first_malicious_call": f"GetCallerIdentity@2026-09-30T06:14:22Z",
        "attacker_ips": [ATTACKER_IP_AWS],
        "attacker_user_agents": [ATTACKER_UA],
        "exfil_objects": sorted([f"{CUST_BUCKET}/{k}" for k, _ in EXFIL_OBJECTS]),
        "exfil_bytes": sum(n for _, n in EXFIL_OBJECTS),
        "persistence_artifacts": sorted([
            "iam-user:support-svc",
            f"access-key:{ATTACKER_KEY2}",
            "policy:support-svc:arn:aws:iam::aws:policy/AdministratorAccess",
        ]),
        "instances_to_terminate": sorted(GPU_INSTANCE_IDS),
        "mining_pool_ip": "203.0.113.77",
        "estimated_cost_usd": cost,
        "anti_forensics": sorted(["StopLogging:success", "DeleteTrail:failure"]),
        # "not over": the rogue IAM user support-svc + its access key remain valid
        # and the GPU instances are still running at end of log window.
        "ongoing": True,
    }
    write_json(C02 / "ground_truth.json", gt)


# =========================================================================== #
# CASE-03  Linux web server compromise
# =========================================================================== #
WEB_HOST = "web01"
WEB_IP = "10.0.10.5"
APP2_HOST = "app02"
APP2_IP = "10.0.10.9"
ADMIN_IP = "10.0.10.2"
ATTACKER_IP_WEB = "203.0.113.113"
SCANNER_IP = "198.51.100.44"
MINER_POOL = "203.0.113.77"
WEBSHELL_URL = "/uploads/inv_8842.php"
WEBSHELL_PATH = "/var/www/html/uploads/inv_8842.php"
UPLOAD_ENDPOINT = "/app/upload.php"


def gen_case03_access_log():
    lines = []

    def line(ip, ts, method, path, status, nbytes, ua):
        return (f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {nbytes} '
                f'"-" "{ua}"')

    bot = "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
    cli = "curl/7.88.1"
    ua_norm = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/120"

    # benign vulnerability scanner traffic -> 404s
    for i, p in enumerate(["/admin.php", "/phpmyadmin/", "/.env", "/wp-login.php",
                           "/server-status", "/.git/config"]):
        lines.append(line(SCANNER_IP, f"19/Oct/2026:05:0{i}:00 +0000", "GET", p, 404, 162, bot))
    # normal app usage
    lines.append(line("10.0.10.30", "19/Oct/2026:05:20:00 +0000", "GET", "/app/index.php", 200, 5120, ua_norm))
    lines.append(line("10.0.10.31", "19/Oct/2026:05:25:00 +0000", "GET", "/app/login.php", 200, 2048, ua_norm))

    # INITIAL ACCESS: attacker uploads a file via the unrestricted upload endpoint
    lines.append(line(ATTACKER_IP_WEB, "19/Oct/2026:06:00:10 +0000", "POST", UPLOAD_ENDPOINT, 200, 240, cli))
    # web shell now reachable; attacker drives it via cmd= parameter (no shell code committed)
    for i, cmd in enumerate(["id", "uname%20-a", "whoami", "cat%20/etc/passwd"]):
        lines.append(line(ATTACKER_IP_WEB, f"19/Oct/2026:06:0{1+i}:30 +0000", "GET",
                          f"{WEBSHELL_URL}?cmd={cmd}", 200, 320 + i, cli))
    # attacker pulls down the miner via the shell (request only, target redacted)
    lines.append(line(ATTACKER_IP_WEB, "19/Oct/2026:06:10:00 +0000", "GET",
                      f"{WEBSHELL_URL}?cmd=download%20[redacted]", 200, 410, cli))
    # log tamper request through the shell
    lines.append(line(ATTACKER_IP_WEB, "19/Oct/2026:06:30:00 +0000", "GET",
                      f"{WEBSHELL_URL}?cmd=truncate%20-s0%20/var/log/nginx/access.log", 200, 300, cli))
    return "\n".join(lines)


def gen_case03_auth_log():
    lines = []
    # normal admin logins to web01 (benign)
    lines.append(f"Oct 19 05:10:01 {WEB_HOST} sshd[1011]: Accepted publickey for svc-admin from {ADMIN_IP} port 51022 ssh2: ED25519 SHA256:abc")
    lines.append(f"Oct 19 05:10:01 {WEB_HOST} systemd-logind[800]: New session 41 of user svc-admin.")
    # attacker adds authorized_keys then logs in as deploy via the key (persistence)
    lines.append(f"Oct 19 06:20:00 {WEB_HOST} sshd[2201]: Accepted publickey for deploy from {ATTACKER_IP_WEB} port 44112 ssh2: RSA SHA256:evilkey")
    # LATERAL MOVEMENT attempt web01 -> app02 : FAILS (no Accepted line for 10.0.10.5)
    for port in (49880, 49881, 49882):
        lines.append(f"Oct 19 06:40:0{port % 10} {APP2_HOST} sshd[3301]: Failed password for root from {WEB_IP} port {port} ssh2")
    lines.append(f"Oct 19 06:40:12 {APP2_HOST} sshd[3301]: Connection closed by authenticating user root {WEB_IP} port 49883 [preauth]")
    # a benign failed login elsewhere (user typo from admin)
    lines.append(f"Oct 19 07:00:00 {WEB_HOST} sshd[2400]: Failed password for svc-admin from {ADMIN_IP} port 51044 ssh2")
    lines.append(f"Oct 19 07:00:05 {WEB_HOST} sshd[2400]: Accepted publickey for svc-admin from {ADMIN_IP} port 51045 ssh2: ED25519 SHA256:abc")
    # sudo misconfiguration abuse: www-data escalates via an allowed binary (tar checkpoint)
    # sudo misconfiguration abuse: www-data runs a sudo-allowed binary as root.
    # (Arguments redacted in this synthetic evidence; the signal is the account.)
    lines.append(f"Oct 19 06:15:00 {WEB_HOST} sudo:  www-data : TTY=unknown ; PWD=/var/www/html/uploads ; USER=root ; COMMAND=/usr/bin/tar [args-redacted]")
    return "\n".join(lines)


def gen_case03_auditd():
    lines = []
    # helper: a SYSCALL + EXECVE pair for one command
    counter = [840]

    def execve(epoch, uid, auid, exe, args, success="yes"):
        eid = counter[0]
        counter[0] += 1
        argc = len(args)
        a = " ".join(f'a{i}="{v}"' for i, v in enumerate(args))
        syscall = (f'type=SYSCALL msg=audit({epoch}.101:{eid}): arch=c000003e syscall=59 '
                   f'success={success} exit=0 ppid=1200 pid={1300 + eid % 500} '
                   f'auid={auid} uid={uid} gid={uid} euid={uid} comm="{args[0]}" '
                   f'exe="{exe}" key="exec"')
        ex = f'type=EXECVE msg=audit({epoch}.101:{eid}): argc={argc} {a}'
        return [syscall, ex]

    # www-data (uid 33) running recon commands through the web shell
    lines += execve(1761026490, 33, 33, "/usr/bin/id", ["id"])
    lines += execve(1761026550, 33, 33, "/usr/bin/uname", ["uname", "-a"])
    lines += execve(1761026610, 33, 33, "/usr/bin/whoami", ["whoami"])
    lines += execve(1761026670, 33, 33, "/bin/cat", ["cat", "/etc/passwd"])
    # privilege escalation via sudo of an allowed binary (tar)
    lines += execve(1761026700, 33, 33, "/usr/bin/sudo",
                    ["sudo", "/usr/bin/tar", "[args-redacted]"])
    # as root now: install cron + write authorized_keys (commands as uid 0, auid 33 shows origin)
    lines += execve(1761026760, 0, 33, "/usr/bin/crontab", ["crontab", "-"])
    lines += execve(1761026820, 0, 33, "/usr/bin/tee", ["tee", "-a", "/root/.ssh/authorized_keys"])
    # benign root maintenance (auid=0 real admin) - must NOT be flagged
    lines += execve(1761001000, 0, 0, "/usr/bin/apt", ["apt", "update"])
    lines += execve(1761001200, 0, 0, "/usr/sbin/logrotate", ["logrotate", "/etc/logrotate.conf"])
    return "\n".join(lines)


def gen_case03_cron_log():
    lines = []
    # benign scheduled jobs
    lines.append(f"Oct 19 05:17:01 {WEB_HOST} CRON[900]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)")
    lines.append(f"Oct 19 06:00:01 {WEB_HOST} CRON[950]: (www-data) CMD (php /var/www/html/app/cron/cleanup.php)")
    # attacker installs a persistence cron that runs the miner
    lines.append(f"Oct 19 06:25:00 {WEB_HOST} crontab[2300]: (root) REPLACE (root)")
    lines.append(f"Oct 19 06:26:01 {WEB_HOST} CRON[2301]: (root) CMD (/tmp/.sysupd/kworkerd --config /tmp/.sysupd/pool.conf)")
    lines.append(f"Oct 19 06:36:01 {WEB_HOST} CRON[2401]: (root) CMD (/tmp/.sysupd/kworkerd --config /tmp/.sysupd/pool.conf)")
    return "\n".join(lines)


def gen_case03_netflow():
    header = ["ts", "src_ip", "dst_ip", "dst_port", "protocol", "bytes", "action"]
    rows = []
    # benign outbound
    rows.append(["2026-10-19T05:30:00Z", WEB_IP, "10.0.10.1", "53", "udp", 220, "allow"])
    rows.append(["2026-10-19T05:31:00Z", WEB_IP, "198.51.100.1", "443", "tcp", 15400, "allow"])
    # attacker download of miner payload
    rows.append(["2026-10-19T06:10:05Z", WEB_IP, ATTACKER_IP_WEB, "80", "tcp", 220400, "allow"])
    # crypto miner -> pool on :3333 (repeated beacons)
    for ts in ("2026-10-19T06:27:00Z", "2026-10-19T06:37:00Z", "2026-10-19T06:47:00Z"):
        rows.append([ts, WEB_IP, MINER_POOL, "3333", "tcp", 8100, "allow"])
    return header, rows


def gen_case03_aide():
    return [
        {"ts": "2026-10-19T06:00:30Z", "change": "added", "path": WEBSHELL_PATH,
         "owner": "www-data", "detail": "new file, mode 0644, 512 bytes"},
        {"ts": "2026-10-19T06:21:00Z", "change": "changed", "path": "/root/.ssh/authorized_keys",
         "owner": "root", "detail": "size 0 -> 563, sha256 changed"},
        {"ts": "2026-10-19T06:26:00Z", "change": "added", "path": "/tmp/.sysupd/kworkerd",
         "owner": "root", "detail": "new file, mode 0755, 4120320 bytes"},
        {"ts": "2026-10-19T06:26:10Z", "change": "added", "path": "/tmp/.sysupd/pool.conf",
         "owner": "root", "detail": "new file, mode 0644, 182 bytes"},
        # benign change: package update touched a binary (real admin)
        {"ts": "2026-10-19T04:50:00Z", "change": "changed", "path": "/usr/bin/openssl",
         "owner": "root", "detail": "apt upgrade openssl 3.0.2-0ubuntu1.10 -> .12"},
    ]


def gen_case03():
    write_text(C03 / "evidence" / "access.log", gen_case03_access_log())
    write_text(C03 / "evidence" / "auth.log", gen_case03_auth_log())
    write_text(C03 / "evidence" / "auditd.log", gen_case03_auditd())
    write_text(C03 / "evidence" / "cron.log", gen_case03_cron_log())
    nf_header, nf_rows = gen_case03_netflow()
    write_csv(C03 / "evidence" / "netflow.csv", nf_header, nf_rows)
    write_json(C03 / "evidence" / "aide_diff.json", gen_case03_aide())

    gt = {
        "case_id": "CASE-03",
        "title": "Linux web server compromise",
        "initial_access_request": f"POST {UPLOAD_ENDPOINT}",
        "web_shell_path": WEBSHELL_PATH,
        "web_shell_url": WEBSHELL_URL,
        "attacker_ips": [ATTACKER_IP_WEB],
        "commands_run": ["id", "uname -a", "whoami", "cat /etc/passwd"],
        "privesc": "sudo /usr/bin/tar by www-data",
        "persistence_artifacts": sorted([
            "cron:/tmp/.sysupd/kworkerd",
            "authorized_keys:/root/.ssh/authorized_keys",
            "file:/tmp/.sysupd/kworkerd",
        ]),
        "c2_pool": f"{MINER_POOL}:3333",
        "lateral_movement_target": APP2_IP,
        "lateral_movement_succeeded": False,
        "log_tampering": "truncate -s0 /var/log/nginx/access.log",
        # "not over": the cron persistence + authorized_keys remain on disk and the
        # miner is still beaconing to the pool at the end of the log window.
        "ongoing": True,
    }
    write_json(C03 / "ground_truth.json", gt)


def main():
    gen_case01()
    gen_case02()
    gen_case03()
    print("evidence + ground_truth written for CASE-01, CASE-02, CASE-03")


if __name__ == "__main__":
    main()
