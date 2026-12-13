# loggen

**A fake company that produces real logs, so you can build and test detections without having to build a complete lab.**

loggen simulates the IT estate of a fictitious company and writes the logs it would produce, in each
product's native format. Normal activity runs all day, and attack scenarios regularly play out across
several log sources with the same victim, attacker and user, the way a real incident does. Point your
SIEM's usual collectors at it and check what your rules catch.

It is **only a log generator**. Parsing, enrichment, correlation and detection stay in your SIEM.

```mermaid
flowchart LR
    C["fake company<br/>users, hosts, cloud"] --> G["loggen<br/>normal activity<br/>+ attack scenarios"]
    G --> L["raw vendor logs<br/>files or syslog"]
    L --> S["your collectors<br/>and SIEM"]
    S --> D["detections<br/>to test and tune"]
```

## What you get

* **15 log sources in their real formats:** FortiGate, Linux auth.log and auditd, Nginx,
  Windows Security / Sysmon / PowerShell / System (Event XML), AWS CloudTrail, GCP Cloud Audit Logs,
  Azure Activity, Entra ID sign-in and audit logs, Microsoft 365 audit, and Suricata alerts from
  generated network traffic.
* **28 attack scenarios** mapped to MITRE ATT&CK: brute force, phishing to C2, password spraying,
  lateral movement, LSASS dumping, DCSync, Kerberoasting and AS-REP roasting, MFA fatigue and BEC,
  OAuth consent phishing, cloud persistence and exfiltration, plus replays of real recorded attacks.
  They follow the clock: user-driven attacks in working hours, intrusions mostly at night and on weekends.
* **Benign look-alikes** (admin PsExec, Entra Connect sync, SPN registration, stale-password lockouts,
  offboarding) that trigger the same detections, marked benign in the ground truth.
* **A ground-truth file** listing every scenario run (verdict, time, techniques, entities), to check which
  alerts should have fired.
* **Formats checked against real logs** from real product instances.

**Have an overview of the generated logs:** the [`samples/`](samples) folder has example logs for
every source, exactly as loggen writes them.

## Quick start

Requirements: Docker with Compose v2, and Internet access on first start.

```bash
cp .env.example .env
make up                                            # logs appear under ./output/logs/
make scenario NAME=ssh_bruteforce_success FAST=1   # fire an attack right now
make list                                          # every source and scenario
```

To receive syslog instead of reading files, set `SYSLOG_ENABLED=true` in `.env`. Each log type then
goes to its own port (5514-5525).

## Documentation

Everything else is in the **[wiki](../../wiki)**:

* [How it works](../../wiki/How-it-works): architecture and diagrams
* [Log sources](../../wiki/Log-sources) and [Attack scenarios](../../wiki/Attack-scenarios)
* [Sending to a SIEM](../../wiki/Sending-to-a-SIEM): [Elastic](../../wiki/SIEM-Elastic), [Splunk](../../wiki/SIEM-Splunk), [Sekoia.io](../../wiki/SIEM-Sekoia)
* [Configuration](../../wiki/Configuration), [Writing scenarios](../../wiki/Writing-scenarios), [Operations](../../wiki/Operations), [Development](../../wiki/Development)
