# Elastic (Fleet-managed or standalone Elastic Agent)

Install an Elastic Agent on the Docker host, or on a host that can reach the syslog ports. Then add
these integrations to its policy. Each one ingests the raw vendor format with its own ingest pipeline,
exactly as it would in production.

| loggen source | Elastic integration | Input to enable | Setting |
|---|---|---|---|
| fortigate | **Fortinet FortiGate Firewall Logs** | TCP (or UDP) | listen `0.0.0.0:5514`, *or* the log-file input on `<repo>/output/logs/fortigate/*.log` |
| linux_auth | **System** | Collect logs from System instances → auth | paths: `<repo>/output/logs/linux/auth.log*` (disable the syslog dataset if you don't need it) |
| linux_auditd | **Auditd Logs** | log file | paths: `<repo>/output/logs/linux/audit.log*` (the raw `audit.log` format with the ENRICHED `\x1d` separator, which the integration's pipeline handles) |
| squid | **Squid Logs** | TCP/UDP or log file | `:5516` or `<repo>/output/logs/squid/access.log*` |
| nginx | **Nginx** | access logs | paths: `<repo>/output/logs/nginx/access.log*` (turn off metrics and error logs) |
| Suricata | **Suricata** | eve logs | paths: `<repo>/output/suricata/eve.json` |
| windows_* | **Custom Logs (Filestream)** or **Custom TCP Logs** | see below | |
| aws_cloudtrail, gcp_audit, azure_activity, entra_signin, entra_audit, m365_audit | **Custom Logs (Filestream)** with the cloud integration's dataset | see [Cloud sources](#cloud-sources) | |

Notes:
* The FortiGate integration takes the timezone from the `tz=` field, and the auth.log file carries an
  RFC 3339 offset (Ubuntu 24.04 rsyslog default). For sources received over RFC 3164 syslog, set the
  integration's **timezone** option to the inventory timezone (`Europe/Paris` by default,
  `company.timezone` in `config/inventory.yml`).
* The `<repo>/output/...` paths must be readable by the agent. If the agent runs in a container, mount
  the folder.

## Windows events

The Windows integration reads the Windows Event Log API and cannot read these files. loggen writes the
XML that the API renders. Beats and Elastic Agent ship a processor, `decode_xml_wineventlog`, that turns
that XML into the same `winlog.*` document Winlogbeat produces.

**Custom Logs (Filestream)**, one integration instance per channel:

* Paths: `<repo>/output/logs/windows/security.xml.log` (repeat with `sysmon.xml.log`,
  `powershell.xml.log`, `system.xml.log`)
* Dataset name: for example `windows_xml.security`
* Processors (Advanced options):

```yaml
- decode_xml_wineventlog:
    field: message
    target_field: winlog
    map_ecs_fields: true
- timestamp:
    field: winlog.time_created
    layouts: ['2006-01-02T15:04:05.999999999Z']
    ignore_failure: true
```

With **Custom TCP Logs** instead, listen on `5518` (set `SYSLOG_ENABLED=true`, and leave
`SYSLOG_WINDOWS_FORMAT=auto` so each line is a raw XML event) and use the same processors.

To reuse Elastic's Windows/Sysmon ingest pipelines and prebuilt rules, which expect
`data_stream.dataset: windows.sysmon_operational`, `system.security`, and so on, you can set those
dataset names on the custom integration. Those pipelines were written for Winlogbeat documents, and
`decode_xml_wineventlog` emits that same schema. Check a few documents in Discover after the first
ingest: `event.code`, `winlog.event_data.*` and `process.*` should be populated.

## Cloud sources

The AWS, Google Cloud Platform, Azure Logs and Microsoft 365 integrations collect through APIs
(S3/SQS, Pub/Sub, Event Hub, Management Activity API), and none of them has a file input. Their
parsing lives in index templates and ingest pipelines installed with the integration's assets, and
it expects one record per document, which is what loggen writes.

1. Install the assets: **Integrations → AWS / Google Cloud Platform / Azure Logs / Microsoft 365 →
   Settings → Install** (no need to add the integration to a policy).
2. Add one **Custom Logs (Filestream)** integration per source with the integration's dataset name. The
   managed index template for `logs-<dataset>-*` then applies the integration's default ingest pipeline
   and mappings:

| loggen file | Dataset name |
|---|---|
| `<repo>/output/logs/cloud/aws/cloudtrail.json*` | `aws.cloudtrail` |
| `<repo>/output/logs/cloud/gcp/audit.json*` | `gcp.audit` |
| `<repo>/output/logs/cloud/azure/activity.json*` | `azure.activitylogs` |
| `<repo>/output/logs/cloud/azure/signin.json*` | `azure.signinlogs` |
| `<repo>/output/logs/cloud/azure/audit.json*` | `azure.auditlogs` |
| `<repo>/output/logs/cloud/m365/audit.json*` | `o365.audit` |

3. Leave the JSON parsing to the pipeline: do not add a JSON parser to the custom input. The pipelines
   read the raw record from `message` / `event.original`.

After the first documents arrive, check `event.action` and the provider fields (`aws.cloudtrail.*`,
`gcp.audit.*`, `azure.signinlogs.*`, `azure.auditlogs.*`, `o365.audit.*`). If a document shows `_ingest` pipeline errors, compare
the installed integration version's expected input with one line of the file.

Elastic's prebuilt rules for these integrations target the behaviors the cloud scenarios produce (IAM
user and access key creation, CloudTrail logging stopped, GuardDuty detector deleted, service-account
key creation, VM Run Command, inbox forwarding rules, MFA push bombing, password spraying). Rule names
and coverage vary by version; check each scenario with `make scenario NAME=… FAST=1`.

## Detection rules

Enable the prebuilt rules for the integrations above (Security → Rules → Add Elastic rules). The
scenarios are built to trigger the usual ones: SSH brute force, LSASS access, encoded PowerShell,
user added to Domain Admins, security log cleared, and IDS/IPS alerts. Which rules actually fire depends
on your rule versions and the Windows ingestion choice above, so check each scenario with
`make scenario NAME=… FAST=1` and match alerts to runs with `output/logs/_ground_truth/scenarios.jsonl`.

[Geneve](https://github.com/elastic/geneve) complements this for Elastic-only rule coverage. It writes
ECS documents directly rather than raw logs.
