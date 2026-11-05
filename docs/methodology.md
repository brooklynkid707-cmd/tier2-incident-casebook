# How a Tier 2 analyst works an escalation

This is the method the three cases in this repo follow. It is written to be read
by a hiring manager in a few minutes and to match what the code actually does.

## 1. Take the handoff without taking the conclusion

A Tier 1 escalation gives you a starting point, not an answer. Every ticket in
this casebook contains at least one wrong or incomplete detail - a single
"contained" account that was actually two, "mining only" that was actually data
theft, an "SSH brute force" that was actually a file upload. The first discipline
of Tier 2 is to treat the ticket's **assessment** as a hypothesis and the ticket's
**observations** as leads, and to re-derive the conclusion from raw evidence.

## 2. The scoping loop

For every incident, answer the same questions, in roughly this order:

1. **Who** - which identities, hosts and source addresses are involved?
2. **What** - what did the attacker do at each step?
3. **When** - build a UTC timeline; establish first malicious activity and dwell time.
4. **How did they get in** - the initial access vector (not the first thing you noticed).
5. **How far did they get** - every mailbox/object/host touched; every persistence artifact.
6. **Is it over** - does any attacker access survive your containment so far?

Each `questions.yaml` in this repo is exactly that checklist, and each
`analytics/caseNN.py` answers every item from the evidence with a reference back
to the file and record that proves it.

## 3. Hypothesis -> query -> pivot

Work is iterative:

- Form a hypothesis ("the session was stolen, not the password").
- Turn it into a concrete query over one source ("same sessionId, new country,
  conditional access notApplied").
- Pivot on what you find (an attacker IP) into the other sources (what did that IP
  do in the audit log?).
- Stop when every lead is either explained as benign or attributed to the attacker.

The benign look-alikes matter as much as the malicious events: a scan that 404s, a
legitimate newsletter inbox rule, a developer's normal key use, admin maintenance
as root. Scoping is only trustworthy if you can say *why* each of those is not the
attacker, which is why the test-suite checks that the analytics stay quiet on them.

## 4. Evidence handling

- Keep a reference (file + record index) for every claim. The reports in this repo
  carry an evidence-reference count for each scoping answer for this reason.
- Never edit evidence. Derive, don't mutate.
- Defang indicators before they go in a report so a reader cannot fat-finger a live
  click. The `iocs` module does this for every indicator.

## 5. Containment is a decision with tradeoffs

Containment is where Tier 2 earns its grade. Each case report lays out the options
and the tradeoff, not just the action:

- **Revoke sessions now vs. watch the attacker** - immediate revocation stops an
  active fraud but tips the attacker off and ends your visibility.
- **Terminate instances vs. snapshot first** - terminating stops the cost bleed
  fastest; snapshotting preserves forensic evidence at a small cost.
- **Isolate vs. power off a host** - isolation preserves volatile memory for
  forensics; power-off guarantees the malware stops.

There is rarely a single right answer; there is a right answer *for this incident*,
and the job is to state it with its cost.

## 6. Decision points: when to escalate further

Escalate out of the SOC when any of these is true:

| Trigger | Escalate to |
| --- | --- |
| Confirmed exfiltration of PII / regulated data | IR lead + Legal + DPO (breach notification) |
| Business fraud in flight (BEC payment) | IR lead + Finance + the affected customer/vendor |
| Attacker holds standing admin credentials in production | IR lead + Cloud/Platform owner |
| Scope exceeds one shift or one analyst | IR lead (declare an incident, open a bridge) |
| Possible customer impact or contractual notification | Legal + Account management |

CASE-02 trips the data-exfiltration trigger; CASE-01 trips the business-fraud
trigger. The `escalation-to-ir.md` template is what you hand over at that point.

## 7. Report for two audiences

Every report has an **executive summary** in plain English with business impact
(what a manager needs in five sentences) and a **technical body** with the timeline,
IOCs, ATT&CK mapping and exact artifacts (what an engineer needs to remediate).
The same findings drive both; only the language changes.
