# Splunk

Either a Universal Forwarder monitors the files, or an SC4S / HEC / TCP input receives syslog.
Install the matching add-ons so sourcetypes are parsed and CIM-mapped:
*Fortinet FortiGate Add-On*, *Splunk Add-on for Unix and Linux*, *Splunk Add-on for Squid Proxy*,
*Splunk Add-on for NGINX*, *Splunk Add-on for Microsoft Windows*, *Splunk Add-on for Sysmon*,
*TA for Suricata*, and for the cloud sources *Splunk Add-on for AWS*, *Splunk Add-on for Google Cloud
Platform*, *Splunk Add-on for Microsoft Azure* and *Splunk Add-on for Microsoft Office 365*.

## Universal Forwarder: `inputs.conf`

```ini
# Replace /opt/log-generator with your clone path
[monitor:///opt/log-generator/output/logs/fortigate/fortigate.log]
sourcetype = fortigate_log
index = lab

[monitor:///opt/log-generator/output/logs/linux/auth.log]
sourcetype = linux_secure
index = lab

[monitor:///opt/log-generator/output/logs/linux/audit.log]
sourcetype = linux:audit
index = lab

[monitor:///opt/log-generator/output/logs/squid/access.log]
sourcetype = squid:access
index = lab

[monitor:///opt/log-generator/output/logs/nginx/access.log]
sourcetype = nginx:plus:access
index = lab

# Windows XML: same sourcetype/source as the Windows UF would produce with renderXml=true
[monitor:///opt/log-generator/output/logs/windows/security.xml.log]
sourcetype = XmlWinEventLog
source = XmlWinEventLog:Security
index = lab

[monitor:///opt/log-generator/output/logs/windows/sysmon.xml.log]
sourcetype = XmlWinEventLog
source = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
index = lab

[monitor:///opt/log-generator/output/logs/windows/powershell.xml.log]
sourcetype = XmlWinEventLog
source = XmlWinEventLog:Microsoft-Windows-PowerShell/Operational
index = lab

[monitor:///opt/log-generator/output/logs/windows/system.xml.log]
sourcetype = XmlWinEventLog
source = XmlWinEventLog:System
index = lab

[monitor:///opt/log-generator/output/suricata/eve.json]
sourcetype = suricata
index = lab

# Cloud sources: one JSON record per line (as the add-ons' API inputs index them)
[monitor:///opt/log-generator/output/logs/cloud/aws/cloudtrail.json]
sourcetype = aws:cloudtrail
index = lab

[monitor:///opt/log-generator/output/logs/cloud/gcp/audit.json]
sourcetype = google:gcp:pubsub:message
index = lab

[monitor:///opt/log-generator/output/logs/cloud/azure/activity.json]
sourcetype = azure:monitor:activity
index = lab

[monitor:///opt/log-generator/output/logs/cloud/azure/signin.json]
sourcetype = azure:monitor:aad
index = lab

[monitor:///opt/log-generator/output/logs/cloud/azure/audit.json]
sourcetype = azure:monitor:aad
index = lab

[monitor:///opt/log-generator/output/logs/cloud/m365/audit.json]
sourcetype = o365:management:activity
index = lab
```

Sourcetype names differ between add-on versions; check each add-on's documentation. The cloud
sourcetypes rely on `KV_MODE = json` (set by the add-ons); timestamps are extracted from `eventTime`,
`timestamp`, `time` and `CreationTime`. The Windows XML
is the format Splunk's Windows add-on and the Splunk attack_data datasets use. Security Content /
ESCU detections built on `XmlWinEventLog` work unchanged.

## Syslog instead of files

[SC4S](https://splunk.github.io/splunk-connect-for-syslog/) identifies FortiGate, Squid and Linux by
content on its default port. Set `SYSLOG_HOST` to SC4S, point every `SYSLOG_PORT_*` to 514, and
keep Windows on files (or a dedicated TCP input with `sourcetype=XmlWinEventLog`, since SC4S does not
handle raw Windows XML).
