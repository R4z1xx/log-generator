# Log samples

What loggen writes, one folder per log source, so you can see the output before running anything.

Every event type of every source appears a few times, starting **10 March 2026 at 09:30** (Europe/Paris)
for the fictitious company **Hexent Logistics** (AD domain `hexent.local`). Within a source, events
are in time order, a few seconds to a minute apart.

## What each folder contains

| File | What it is |
|---|---|
| `<name>.log` / `<name>.json` | The file exactly as loggen writes it under `./output/logs/` (same name), one event per line. This is what a file collector (Elastic Agent, Splunk UF, Filebeat...) reads. |
| `syslog.log` | The first events as a syslog receiver gets them on the source's port (RFC 3164 or RFC 5424 header + the same record). Only present when it differs from the file. |
| `examples.pretty.json` | Cloud sources: one record per operation, indented so it is easy to read. The real files have one compact record per line. |
| `*.json.log` | Windows sources: the NXLog-style JSON variant (`LOGGEN_WINDOWS_FORMAT=json`) next to the default Event XML. |

| Folder | Product | Files |
|---|---|---|
| [`fortigate`](fortigate) | FortiGate firewall (FortiOS 7.x) | `fortigate.log`, `syslog.log` |
| [`linux_auth`](linux_auth) | Ubuntu 24.04 `/var/log/auth.log` | `auth.log`, `syslog.log` |
| [`linux_auditd`](linux_auditd) | Ubuntu 24.04 auditd (`/var/log/audit/audit.log`) | `audit.log`, `syslog.log` |
| [`squid`](squid) | Squid proxy access log | `access.log`, `syslog.log` |
| [`nginx`](nginx) | Nginx access log (public website) | `access.log`, `syslog.log` |
| [`windows_security`](windows_security) | Windows Security channel | `security.xml.log`, `security.json.log` |
| [`windows_sysmon`](windows_sysmon) | Sysmon | `sysmon.xml.log`, `sysmon.json.log` |
| [`windows_powershell`](windows_powershell) | PowerShell Operational (4104) | `powershell.xml.log`, `powershell.json.log` |
| [`windows_system`](windows_system) | Windows System channel | `system.xml.log`, `system.json.log` |
| [`aws_cloudtrail`](aws_cloudtrail) | AWS CloudTrail | `cloudtrail.json`, `syslog.log`, `examples.pretty.json` |
| [`gcp_audit`](gcp_audit) | GCP Cloud Audit Logs | `audit.json`, `syslog.log`, `examples.pretty.json` |
| [`azure_activity`](azure_activity) | Azure Activity Log | `activity.json`, `syslog.log`, `examples.pretty.json` |
| [`entra_signin`](entra_signin) | Entra ID sign-in logs | `signin.json`, `syslog.log`, `examples.pretty.json` |
| [`entra_audit`](entra_audit) | Entra ID audit logs | `audit.json`, `syslog.log`, `examples.pretty.json` |
| [`m365_audit`](m365_audit) | Microsoft 365 audit (Management Activity API) | `audit.json`, `syslog.log`, `examples.pretty.json` |
| [`suricata`](suricata) | Suricata 7 IDS on the generated network traffic | `eve.json`, `fast.log`, `alerts.pretty.json` |

## Good to know

* **Attack events are mixed in.** Each folder also contains the event types that only attack
  scenarios produce (failed logons, IPS alerts, inbox rules, consent grants...), so a sample shows the
  full range of what a source can emit. In a real run, these only appear during scenarios.
* **Everything is fictitious.** Names, accounts, hosts, tenants, account IDs and keys are made up.
  Public IP addresses are random, picked so that GeoIP lookups give realistic countries and
  providers; they do not point to real attackers or real visitors.
* **Suricata** was run for real (Suricata 7.0.17 with the ET Open ruleset, reading the PCAPs that
  loggen generates for its baseline traffic and for seven attack scenarios). `eve.json` keeps every
  alert, DNS, TLS, HTTP, SMB and fileinfo event, and a selection of flow records.

## Regenerating

```bash
make samples
```

This rewrites every folder except `suricata` with a fixed company and seed, so the output is identical
from one run to the next unless templates change. The Suricata samples come from the `ids` profile
(`LOGGEN_PCAP=true`, `make up-ids`): its `eve.json` lands in `./output/suricata/`.
