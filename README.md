# loggen: a synthetic enterprise that generates logs for your SIEM

loggen pretends to be the network of a fictitious company (50 users, 2 DCs, servers, a FortiGate, a
Squid proxy, a public website, and a cloud estate on AWS, GCP, Azure and Microsoft 365). The company's name, AD domain and host names are picked at random
when an instance starts for the first time, then kept (see [Company identity](#company-identity)). It continuously generates **benign baseline activity**
and, on top of it, **multi-source attack scenarios**. Everything is written in the **raw vendor format**
(FortiGate key=value, auth.log, Squid, Nginx, Windows Event XML, Suricata eve.json, AWS CloudTrail,
GCP Cloud Audit Logs, Azure Activity, Entra ID sign-ins, Microsoft 365 audit).

Your SIEM receives the data through the same collectors and parsers it would use in production
(Elastic Agent integrations, Splunk TAs, Sekoia intakes...). Moving to another SIEM only changes the last hop.

```
 ┌──────────────────────────── docker compose ────────────────────────────┐
 │ config/inventory.yml   fake company: users, hosts, subnets, firewall   │
 │                                                                        │
 │ generator ─ baseline ── templates/<source>/*.j2 (Jinja, real formats)  │──► ./output/logs/**    (files)
 │           ─ scenarios ─ config/scenarios/*.yml (multi-source stories)  │──► syslog tcp/udp/tls  (one port per type)
 │           ─ replay ──── config/datasets.yml (Splunk attack_data, OTRF) │
 │           ─ pcaps ────────┐                                            │
 │                           ▼                                            │
 │ ids profile: tcpreplay → dummy0 → Suricata (ET Open)                   │──► ./output/suricata
 └────────────────────────────────────────────────────────────────────────┘
                          │
        Elastic Agent / Splunk UF·SC4S / Sekoia forwarder / Vector / ...
                          │
                         SIEM
```

## Quick start

Requirements: Docker with Compose v2. Internet access on first start (attack datasets, Suricata rules).

```bash
cp .env.example .env              # or: make env
make up                           # generator only; logs appear under ./output/logs/
make logs                         # follow what it is doing
```

To try the syslog path without a SIEM, set `SYSLOG_ENABLED=true` in `.env` and run `make up-sink`. The
`sink` container writes what it receives to `./output/sink/tcp-<port>.log`.

For network IDS data, set `LOGGEN_PCAP=true` and run `make up-ids` (or `make up-all`).

Fire a scenario on demand, for example to test one detection rule or a SOAR playbook:

```bash
make scenario NAME=phishing_macro_c2           # real-time pacing
make scenario NAME=ssh_bruteforce_success FAST=1   # skip the waits between steps
make list                                      # every source, scenario and dataset
```

Every scenario run is recorded in `output/logs/_ground_truth/scenarios.jsonl`. Each record holds the
run id, MITRE techniques, start and end time, and the entities involved (victim host and IP, user,
attacker IP, domains). Use it to check that the right alerts fired, or to score automation.

## What gets generated

| Source (`templates/…`) | Format | Baseline | Default file | Default syslog port |
|---|---|---|---|---|
| `fortigate` | FortiOS 7.x key=value (`<PRI>date=… time=… devname=…`) | traffic fwd/internal/inbound-deny, DNS filter, web filter, SSL-VPN, admin login | `fortigate/fortigate.log` | 5514 |
| `linux_auth` | `/var/log/auth.log` (sshd, sudo, CRON, useradd; Ubuntu 24.04 RFC 3339 timestamps, `file_format: line` for the old `Mmm dd` style) | admin SSH, sudo, cron, Internet SSH noise on the bastion | `linux/auth.log` | 5515 |
| `linux_auditd` | `/var/log/audit/audit.log` (auditd 3.1 ENRICHED with `name_format = hostname`, so lines start with `node=<host>`; Ubuntu 24.04; execve rule for auid>=1000, sudoers/sshd_config watches, PAM/sshd/sudo/cron/systemd/shadow user records; syslog = audisp-syslog, `local6`, ident `audispd`) | admin SSH sessions with commands and sudo, cron sessions, systemd timer units, Internet SSH failures on the bastion | `linux/audit.log` | 5524 |
| `squid` | Squid native access.log | user browsing (CONNECT/GET) | `squid/access.log` | 5516 |
| `nginx` | combined access log | public website visitors and bots | `nginx/access.log` | 5517 |
| `windows_security` | Event XML, one per line | 4624/4672, 4634, 4768, 4769, 4776, 4688, 4625, 4648 | `windows/security.xml.log` | 5518 |
| `windows_sysmon` | Event XML | Sysmon 1, 3, 11, 22 | `windows/sysmon.xml.log` | 5518 |
| `windows_powershell` | Event XML | 4104 script blocks | `windows/powershell.xml.log` | 5518 |
| `windows_system` | Event XML | 7036 | `windows/system.xml.log` | 5518 |
| `aws_cloudtrail` | CloudTrail record JSON, one per line | SSO users (console/CLI) in office hours, workload roles 24/7 (Lambda, EC2, CI via GitHub OIDC), STS, KMS, SSM, S3 data events, ConsoleLogin | `cloud/aws/cloudtrail.json` | 5519 |
| `gcp_audit` | Cloud Audit Logs `LogEntry` JSON (AuditLog payload) | Admin Activity + Data Access: Compute, GCS, IAM, GKE, BigQuery, Secret Manager, Cloud Run deploys | `cloud/gcp/audit.json` | 5520 |
| `azure_activity` | Azure Activity Log record JSON (Administrative) | VM start/deallocate, deployments, web apps, NSG rules, storage listKeys, backups; Start + Success records per operation | `cloud/azure/activity.json` | 5521 |
| `entra_signin` | Entra ID `SignInLogs` record JSON | interactive sign-ins to M365, Teams, Azure Portal, AWS SSO, Salesforce, GitHub; MFA, conditional access, device, location, ASN | `cloud/azure/signin.json` | 5522 |
| `entra_audit` | Entra ID `AuditLogs` record JSON | MFA-service and My Apps user updates, security info registration, managed-identity certificate roll-over, helpdesk password resets, account enable/disable, B2B invitations, role assignments, app owners and secrets, user consent to apps | `cloud/azure/audit.json` | 5525 |
| `m365_audit` | Office 365 Management Activity API JSON | SharePoint/OneDrive file operations, MailItemsAccessed/Send, inbox rules and auto-replies, Azure AD logons | `cloud/m365/audit.json` | 5523 |
| Suricata (ids profile) | `eve.json` (alert, dns, http, tls, smb, flow, fileinfo...) | benign PCAPs (DNS, HTTPS, HTTP, file-share SMB), regenerated every 30 s | `output/suricata/eve.json` | - |

The formats were modelled on the sample logs that `elastic/integrations` uses for its parser tests.
The unit tests check every template against those shapes. Baseline rates follow an office-hours curve
(`LOGGEN_DIURNAL=false` for a flat rate) and scale with `LOGGEN_RATE`. At the defaults, peak traffic is
roughly 39 lines/s: 32 on-premises (about 10 of them auditd records, since one audited event is
several records) and 7 cloud. Cloud workloads run around the clock; humans appear in
cloud logs during office hours, from the office NAT or from their own (stable) home IP.

### Scenarios (`config/scenarios/`)

Within one run, every step shares the same entities. The victim's IP, the user and the C2 domain are
identical in the firewall, proxy, Sysmon and IDS logs, so correlation and pivots work.

| Scenario | Sources involved | ATT&CK |
|---|---|---|
| `ssh_bruteforce_success` | IDS scan, FortiGate deny/DNAT/IPS, auth.log + auditd failures, then success, sudo root shell, useradd, sudo group, sudoers.d drop-in (same session, tty and uids in both logs) | T1046, T1110.001, T1078, T1548.003, T1136.001, T1098 |
| `phishing_macro_c2` | Squid, FortiGate, Sysmon 1/3/11/13/22, 4688, 4104, IDS (PowerShell UA, .top DNS), 60 s beaconing | T1566, T1059.001, T1547.001, T1071.001 |
| `password_spray_ntlm` | 4625 + 4776 for 25 users, 4740 lockouts, one success | T1110.003 |
| `web_sqli_scan` | Nginx sqlmap requests, FortiGate IPS, Suricata `ET SCAN Sqlmap` | T1190 |
| `external_port_scan` | FortiGate implicit deny flood, IDS SYN scan | T1046 |
| `vpn_impossible_travel` | FortiGate SSL-VPN from France, then failures and success from another country | T1078, T1133 |
| `lateral_movement_psexec` | 4648, FortiGate SMB, 4624 NTLM, 7045 PSEXESVC, Sysmon 1 | T1021.002, T1569.002 |
| `rogue_domain_admin` | 4720/4722, 4728 Domain Admins, 4624, 1102 log cleared | T1136.002, T1098, T1070.001 |
| `malware_download_blocked` | FortiGate DNS/AV/web filter, Squid allow then deny | T1189 |
| `dynamic_dns_beacon` | Sysmon 22 + FortiGate DNS every 30 s, Suricata `ET DYN_DNS` | T1071.004, T1568 |
| `schtasks_persistence` | 4688, 4698 + **replayed** Sysmon recording | T1053.005 |
| `lsass_dump_procdump` | RDP 4624 type 10, FortiGate RDP + **replayed** procdump 4688, Sysmon 10 | T1003.001 |
| `aws_iam_persistence` | CloudTrail: leaked CI access key from a VPS, discovery, region sweep denied by SCP, CreateUser + AdministratorAccess + access key + console password, ConsoleLogin without MFA | T1078.004, T1136.003, T1098.001 |
| `aws_s3_exfil_trail_tamper` | CloudTrail: stolen SSO session, S3 enumeration, bulk GetObject, public bucket policy, GuardDuty DeleteDetector, StopLogging | T1550.001, T1530, T1562.008 |
| `gcp_sa_key_cryptomining` | GCP audit: leaked service-account key, new key on a privileged SA, SetIamPolicy (outsider editor), GPU instances in unused regions with quota errors | T1098.001, T1578.002, T1496 |
| `entra_password_spray` | Entra sign-ins + M365 logons: one hosting IP, 50126 for 30 accounts, 50053 lockouts, a valid password stopped by MFA (50074) | T1110.003 |
| `entra_mfa_fatigue_bec` | Entra 500121 push bombing then success from abroad, attacker registers its own Authenticator (Entra audit), M365 hiding/forwarding inbox rule, mailbox sync, SharePoint bulk download, fraudulent email | T1621, T1098.005, T1564.008, T1114.002, T1534 |
| `entra_oauth_consent_phishing` | Entra sign-in to a look-alike app, user consent to mail scopes (4 correlated audit records), mailbox read by the app from a hosting IP (M365) | T1566.002, T1528, T1550.001, T1114.002 |
| `entra_app_credential_persistence` | Risky admin sign-in, new client secret on an existing app registration, extra owner, Graph Mail.Read application permission, Application Administrator role | T1078.004, T1098.001, T1098.003 |
| `azure_privesc_runcommand` | Risky Entra sign-in to the Azure Portal, Owner role to a backdoor service principal, VM Run Command, storage listKeys, diagnostic settings deleted | T1098.003, T1651, T1562.008 |
| `*_replay` | **replayed** real recordings: Kerberos spray, explicit-credential spray, encoded PowerShell, rundll32, OTRF Mimikatz | various |

The generator launches a random weighted scenario every `LOGGEN_SCENARIO_MIN`–`MAX` seconds
(default 5–15 min), with up to 3 running at once.

### Replayed real attacks (`config/datasets.yml`)

Datasets come from [Splunk attack_data](https://github.com/splunk/attack_data) (XmlWinEventLog) and
[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (JSON). On first use they are
downloaded into the `loggen-cache` volume (`make fetch` to do it upfront). Each replay applies two
transforms:

* **Timestamp rebase.** The first event lands at "now" and the original gaps are kept, capped at
  `replay.max_gap` (5 s by default). Every ISO timestamp in the event is shifted in its own format,
  including `SystemTime`, Sysmon `UtcTime` and OTRF `@timestamp`.
* **Entity rewrite.** Hosts, users, AD domains (FQDN and NetBIOS) and internal IPs are mapped onto the
  inventory with a stable hash: `win-dc-974` always becomes the same DC, and the busiest host becomes the
  scenario's victim. Host/IP pairs seen in Sysmon network events are kept consistent. The Splunk
  forwarder's own noise is dropped.

To add a dataset, append an entry with its `media.githubusercontent.com` URL (attack_data uses Git LFS),
optionally trim it with `event_ids`, `channels` or `max_events`, then reference it from a scenario with
`- replay: <name>`.

## Configuration

| File | What it controls |
|---|---|
| `.env` | company (`LOGGEN_COMPANY`), destination host, ports and protocol, rates, scenario interval, Windows format, IDS on/off, seed |
| `config/generator.yml` | outputs (files, syslog per source, stdout), per-source rates and template weights, replay pacing |
| `config/inventory.yml` | company (random or fixed), subnets, firewall, named users and hosts, autogenerated users, domains, cloud estate (AWS accounts, GCP projects, Azure subscriptions, M365 tenant, who has access) |
| `config/scenarios/*.yml` | attack stories |
| `config/datasets.yml` | replayable recordings |
| `templates/<source>/` | `source.yml` (format, facility, baseline mix) and one Jinja template per event type |

`config/` and `templates/` are mounted read-only into the container. Edit them, run `make validate`,
then `docker compose restart generator`.

### Company identity

With `LOGGEN_COMPANY=random` (the default), the first start of an instance generates a fictitious
company, for example *Velix Pharma*, code `VELIX`, AD domain `velix.local` (NetBIOS `VELIX`), mail
`velix-pharma.com`. It is saved in the `loggen-state` volume (`identity.json`). Restarts, upgrades and
`make scenario` one-shots reuse it, so names stay stable in your SIEM. Host names follow it: `VELIX-DC01`,
`VELIX-WKS-001`, `velix-bastion01`, `VELIX-FGT01`.

| Command | Effect |
|---|---|
| `make identity` | show the current company |
| `make new-identity` | pick a new random company and restart the generator |
| `make clean` | fresh instance: removes volumes and output; the next `make up` picks a new company |
| `LOGGEN_COMPANY="Globex Corporation"` | fixed name instead (code `GLOBEX`, `globex.local`...), not persisted |

`config/inventory.yml` uses tokens that resolve against the identity: `{name}`, `{CODE}`, `{code}`,
`{domain}`, `{netbios}`, `{email_domain}`, `{public_domain}` (e.g. `name: '{CODE}-SQL01'`). To pin a
single field, set it under `company:` (`domain: corp.example.local`). Codes are at most 6 letters, so
Windows names stay within the 15-character NetBIOS limit. User names, IPs and roles depend on the
inventory `seed`, not on the company.

After a change of company, events already in your SIEM keep the old names. Clear the index or
use a new one if you want a clean dataset.

**Reproducibility.** The inventory (names, IPs, MACs, SIDs) is always deterministic for its own `seed`.
Set `LOGGEN_SEED` to also seed event content. Ordering between concurrent tasks still depends on timing.

### Writing a scenario

```yaml
name: my_scenario
description: what it simulates
mitre: [T1110.001]
weight: 1                         # relative chance of being picked
entities:                         # evaluated once per run, shared by every step
  attacker_ip: "{{ ext_ip() }}"
  victim: "{{ pick_host('workstation') }}"
  user: "{{ owner_of(victim) }}"
steps:
  - source: fortigate             # templates/<source>/<template>.j2
    template: traffic_forward
    vars: {src_host: "{{ victim }}", dst_ip: "{{ attacker_ip }}", dst_port: 443}
    count: {min: 5, max: 10}      # repeat (int or range); `i` is the index
    every: {min: 1, max: 3}       # seconds between repeats
  - sleep: {min: 10, max: 30}
  - parallel: [ ...steps... ]     # run concurrently (e.g. beaconing from several sources)
  - replay: lsass_procdump        # dataset from datasets.yml
    pins: {victim: "{{ victim }}", user: "{{ user }}"}
  - pcap:                         # traffic for Suricata (ids profile)
      - {kind: http, src: "{{ victim.ip }}", dst: "{{ attacker_ip }}", host: evil.test, uri: /a.ps1, ua: "curl/8.0"}
      - {kind: dns, src: "{{ victim.ip }}", server: 10.10.10.10, qname: evil.test, answer: "{{ attacker_ip }}"}
      - {kind: syn_scan, src: "{{ attacker_ip }}", dst: "{{ victim.ip }}", ports: "1-1024", open_ports: [445]}
      - {kind: tls, src: "{{ victim.ip }}", dst: "{{ attacker_ip }}", sni: evil.test, profile: tool, repeat: 5}
      - {kind: smb, src: "{{ ws.ip }}", dst: "{{ srv.ip }}", user: "{{ admin.sam }}", domain: "{{ inv.netbios_domain }}",
         workstation: "{{ ws.name }}", server_name: "{{ srv.name }}", dns_domain: "{{ inv.domain }}",
         share: ADMIN$, action: write, files: [{name: tool.exe, size: 200000}], pipes: [svcctl]}
```

Every flow accepts `repeat: N`. Flow kinds:

| kind | What is generated | Suricata events |
|------|-------------------|---------|
| `dns` | UDP query + A answer | `dns` |
| `http` | full TCP session, request + response body | `http`, `fileinfo` |
| `tls` | TLS 1.3 handshake (SNI, ALPN, key share) then encrypted records. `profile`: `browser`, `windows` or `tool` give different cipher/extension lists, so different JA3 values. `exchanges`, `up`/`down` (record size ranges) shape the session | `tls` (sni, ja3, ja3s) |
| `smb` | SMB2 (3.0.2) negotiate, NTLM auth over SPNEGO, optional named pipes on IPC$ (`pipes`), tree connect to `share`, create + read/write + close per file in `files`. `success: false` stops at STATUS_LOGON_FAILURE. A list in `user` makes one session per account (password spray) | `smb` (incl. `ntlmssp` user/domain/host), `fileinfo` |
| `syn_scan` | SYN to each port, SYN/ACK on `open_ports`, RST elsewhere | `flow` |

TLS keys, NTLM responses and file contents are random filler: the sessions carry realistic metadata
but no real credentials or payloads.

Each template documents the variables it accepts in its header comment. Template and expression
helpers include `pick_user(admin=, department=)`, `pick_host(role)`, `get_host(name)`, `get_user(sam)`,
`owner_of(host)`, `ext_ip(country=, hosting=)` (pins the IP's GeoIP country and ASN), `int_ip(net)`,
`egress_ip()`, `user_ip(user)` / `home_ip(user)`, `geo_cc(ip)` / `geo_city(ip)` / `asn(ip)`,
`mal_domain()`, `choice`, `weighted`, `wpick`, `randint`, `chance`, `guid()`, `hexid(n)`, `winpath(...)`
(builds Windows paths without escaping problems) and `fake` (Faker). Cloud helpers: `cloud` (the
estate), `cloud_user('aws'|'gcp'|'azure')`, `aws_account(env)`, `aws_identity(account, user=|role=|iam_user=|service=)`,
`upn(user)`, `entra_oid(user)`, `office_hours()`, `clock()`. Filters include `win_ts`, `sysmon_ts`,
`epoch_ns`, `tzoffset`, `isoz(frac)` (UTC ISO-8601), `json` (compact, field order kept), `prune`, `x`
(XML-escape) and `b64utf16` (PowerShell `-EncodedCommand`). `make validate` renders every template and
dry-runs every scenario.

## Sending to a SIEM

Pick one of two paths, or use both:

1. **Files.** Point Elastic Agent, a Splunk UF, Filebeat, Vector or NXLog at `./output/logs/**`,
   and `./output/suricata/eve.json`. This is the most faithful path: it is exactly how auth.log and
   Suricata are collected in production.
2. **Syslog.** Set `SYSLOG_ENABLED=true`, `SYSLOG_HOST` and the per-type ports in `.env`. Each log type
   goes to its own port, which matches the one-listener-per-integration layout of Elastic Agent and
   most forwarders. TCP uses newline framing by default (`framing: octet` for RFC 6587). Set
   `protocol: tls` with `ca_file` for TLS.

Per-SIEM guides:
[Elastic](integrations/elastic/README.md) · [Splunk](integrations/splunk/README.md) · [Sekoia.io](integrations/sekoia/README.md)

### Windows events: read this

There is no real Windows host, so there is no `.evtx` and no Event Log API. Windows events are
**one-line Event XML** (the XML Windows renders, as WEF, NXLog and Splunk's `XmlWinEventLog` carry it)
or, with `LOGGEN_WINDOWS_FORMAT=json`, **NXLog-style flat JSON**.

* **Splunk** parses the XML natively (`XmlWinEventLog` with the Windows and Sysmon TAs).
* **Elastic.** The Windows integration reads the Event Log API, so it **cannot** ingest these files
  as-is. Use a Custom Logs or Custom TCP input with the Beats `decode_xml_wineventlog` processor
  (it produces the same `winlog.*` fields as Winlogbeat). See the Elastic guide.
* **Sekoia and other NXLog-based intakes.** Use the JSON format.

If you need the native agent path, run a small Windows VM with Winlogbeat or Elastic Agent and forward
the replayed data there instead.

### Cloud logs: read this

In production these logs arrive through provider APIs: CloudTrail from S3 (SQS notifications), GCP
audit logs from a Pub/Sub sink, Azure Activity and Entra sign-ins from Event Hub, M365 from the
Management Activity API. Each of those transports carries a batch (`{"Records": [...]}`, `{"records": [...]}`,
a JSON array...) that the collector splits into single records before parsing. loggen writes **one
native record per line**, which is exactly what the SIEM parser sees after that split, so field names,
nesting and value formats are the real ones.

The difference is only the transport. Use the file path (or syslog, ports 5519-5523 and 5525) with:

* **Elastic.** Install the AWS, GCP, Azure Logs and Microsoft 365 integrations' assets, then ingest the
  files with Custom Logs (Filestream) using the integration's dataset name (`aws.cloudtrail`,
  `gcp.audit`, `azure.activitylogs`, `azure.signinlogs`, `azure.auditlogs`, `o365.audit`), so its index template and
  ingest pipeline apply. See the [Elastic guide](integrations/elastic/README.md#cloud-sources).
* **Splunk.** Monitor the files with the add-ons' sourcetypes (`aws:cloudtrail`, `google:gcp:pubsub:message`,
  `azure:monitor:activity`, `azure:monitor:aad`, `o365:management:activity`).
* **Sekoia.io.** One intake per technology; forward each file or port with its intake key.

The cloud estate (account IDs, project numbers, tenant/subscription/object GUIDs, buckets, VMs,
service accounts/principals) is derived from the inventory seed and the company identity: stable for
an instance, new with a new company. Users authenticate with their AD identity (`<sam>@<email_domain>`)
everywhere: Entra sign-ins, AWS IAM Identity Center sessions, GCP and Azure callers, M365 records.
Office NAT and home IPs geolocate to the company country with consumer-ISP ASNs; attacker IPs come
from hosting providers in the scenario's country, so location and ASN based detections behave.

To reach a real cloud-native pipeline (S3/SQS, Pub/Sub, Event Hub), ship the files with a forwarder
that writes to that service (Vector, Fluent Bit or Logstash have outputs for all of them).

## Operations

* The generator runs non-root with a read-only root filesystem, no capabilities, and a 1 CPU / 512 MB
  limit. A heartbeat healthcheck is exposed to `docker compose ps`.
* Output files rotate at 100 MiB with 3 backups (`max_bytes` / `backups` in `generator.yml`).
  Suricata's `eve.json`, `stats.log` and `fast.log` are copy-truncated
  at 200 MB with one backup (`LOG_MAX_MB` on the suricata service).
* If the syslog destination is unreachable, the generator retries with backoff (up to 30 s) and buffers
  up to 50,000 events per output, then drops and counts them. Throughput, drops and queue sizes are
  logged every 60 s (`stats eps=…`).
* The IDS containers run in their own network namespace. PCAPs are replayed onto a `dummy0` interface,
  so nothing is sent on a real network, and Suricata stamps events with the current time. Drop your
  own PCAPs (for example from malware-traffic-analysis.net) in `./pcaps/`: one is mixed in every 10
  loops. Their IPs are not rewritten to the inventory.
* `make scenario` runs in a second process that appends to the same files as the generator. Each line
  is a single `O_APPEND` write, so lines never interleave, and only the main process rotates files. If
  the ids profile isn't running, scenario PCAPs stop being queued at 200 files.
* `make down` keeps the `loggen-state` (company identity), `loggen-cache` (downloaded datasets) and
  `suricata-lib` (rules) volumes. `make clean` removes them along with `./output`. Two instances on the
  same Docker host need different project names (`docker compose -p lab2 ...`), or they share these
  volumes and therefore the same company.
* `make test` builds the test stage: unit tests plus `loggen validate`. CI runs the same in
  `.github/workflows/ci.yml`.

## Project layout

```
src/loggen/      generator (engine, render, replay, scenarios, outputs, pcapgen, sink, cli)
templates/       one folder per log source, Jinja templates in vendor format
config/          generator.yml, inventory.yml, datasets.yml, scenarios/
ids/             tcpreplay replayer image, Suricata launch script
integrations/    Elastic / Splunk / Sekoia ingestion notes
tests/           pytest suite (format conformance, replay transforms, outputs, pcaps, scenarios)
```
