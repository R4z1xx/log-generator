# Sekoia.io

Sekoia receives logs through **intakes** (one per technology, each with an intake key) and usually
through the **Sekoia forwarder** (a container that listens on one syslog port per intake and forwards
over TLS).

1. Create one intake per technology in Sekoia: Fortinet FortiGate, Linux (auth/syslog), Linux auditd, Squid, NGINX,
   Windows (choose the NXLog-based Windows intake) and Suricata. For the cloud sources: AWS CloudTrail,
   Google Cloud Audit Logs, Azure Activity Logs, Microsoft Entra ID (sign-in and audit logs) and Office 365.
2. Configure the forwarder with one port per intake key, matching the ports in `.env`
   (`SYSLOG_PORT_FORTIGATE=5514`, ...).
3. In `.env`:
   ```bash
   SYSLOG_ENABLED=true
   SYSLOG_HOST=<forwarder host>
   SYSLOG_PROTOCOL=tcp
   LOGGEN_WINDOWS_FORMAT=json      # NXLog-style JSON for the Windows intake
   SYSLOG_WINDOWS_FORMAT=rfc5424   # if the forwarder expects a syslog header
   SYSLOG_CLOUD_FORMAT=auto        # cloud JSON with an RFC 5424 header (ports 5519-5523, 5525)
   ```
4. Suricata is written to a file (`output/suricata/eve.json`). Ship it to its intake
   with a small rsyslog/Vector/Filebeat config that tails the file and sends it to the forwarder
   port you assigned.

In production Sekoia usually pulls cloud logs itself (S3/SQS, Pub/Sub, Event Hub, Management API
connectors). Sending loggen's records to the matching intake through the forwarder gives the same
parsed events, one JSON record per message.

The JSON Windows format uses NXLog `im_msvistalog` field names (`EventID`, `Hostname`, `Channel`,
`SourceName`, plus flattened `EventData`). Check one event in the intake's parsing preview before
relying on detection rules.
