"""Rendered events must keep the vendor formats that SIEM parsers expect."""
import json
import re
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

import pytest

from loggen.events import fmt_line, fmt_raw_pri, fmt_rfc3164, fmt_rfc5424
from loggen.windows import xml_to_json

from conftest import ROOT

# Shapes taken from elastic/integrations pipeline test samples
FORTIGATE = re.compile(r'^date=\d{4}-\d{2}-\d{2} time=\d{2}:\d{2}:\d{2} devname="[^"]+" devid="[^"]+" eventtime=\d+ '
                       r'tz="[+-]\d{4}" logid="\d{10}" type="(traffic|utm|event)" subtype="\w+"')
AUTH_LINE = re.compile(r"^[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \S+ [\w-]+(\[\d+\])?: \S")
NGINX = re.compile(r'^\S+ - \S+ \[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] "[A-Z]+ \S+ HTTP/[\d.]+" '
                   r'\d{3} \d+ "[^"]*" "[^"]*"$')
KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


def all_templates(app, source):
    spec = app.renderer.sources[source]
    return sorted(p.stem for p in spec.dir.glob("*.j2"))


@pytest.mark.parametrize("source", ["fortigate", "linux_auth", "linux_auditd", "nginx", "windows_security",
                                    "windows_sysmon", "windows_powershell", "windows_system", "aws_cloudtrail",
                                    "gcp_audit", "azure_activity", "entra_signin", "entra_audit", "m365_audit"])
def test_every_template_renders(app, source):
    for t in all_templates(app, source):
        for _ in range(5):
            evs = app.renderer.render(source, t)
            assert evs, f"{source}/{t} rendered nothing"
            for ev in evs:
                assert "\n" not in ev.body
                assert "{{" not in ev.body and "{%" not in ev.body


def test_fortigate_format(app):
    for t in all_templates(app, "fortigate"):
        for ev in app.renderer.render("fortigate", t):
            assert FORTIGATE.match(ev.body), ev.body
            keys = [k for k, _ in KV.findall(ev.body)]
            assert len(keys) == len(set(keys)), f"duplicate keys in {t}: {ev.body}"
            assert re.match(r"^<\d+>date=", fmt_raw_pri(ev))


def test_auth_log_format(app):
    for t in all_templates(app, "linux_auth"):
        for ev in app.renderer.render("linux_auth", t):
            assert AUTH_LINE.match(fmt_line(ev)), fmt_line(ev)
            assert re.match(r"^<\d+>[A-Z][a-z]{2} [ \d]\d ", fmt_rfc3164(ev))


def test_nginx_format(app):
    for _ in range(50):
        ng = app.renderer.render("nginx", "access")[0].body
        assert NGINX.match(ng), ng


@pytest.mark.parametrize("source", ["windows_security", "windows_sysmon", "windows_powershell", "windows_system"])
def test_windows_xml_is_valid_and_current(app, source):
    for t in all_templates(app, source):
        for ev in app.renderer.render(source, t):
            root = ET.fromstring(ev.body)
            ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
            st = root.find(f"{ns}System/{ns}TimeCreated").get("SystemTime")
            ts = datetime.strptime(st[:26], "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
            assert abs((datetime.now(timezone.utc) - ts).total_seconds()) < 10
            assert root.find(f"{ns}System/{ns}Computer").text == ev.host
            j = json.loads(xml_to_json(ev.body))
            assert j["Hostname"] == ev.host and isinstance(j["EventID"], int)


def test_scenario_overrides_reach_templates(app, inv):
    victim = inv.hosts_where(role="workstation")[3]
    ev = app.renderer.render("windows_sysmon", "network_connect_3",
                             {"computer": victim, "dst_ip": "203.0.113.9", "dst_port": 8443})[0]
    assert f"<Computer>{victim.fqdn}</Computer>" in ev.body
    assert "<Data Name='DestinationIp'>203.0.113.9</Data>" in ev.body
    assert f"<Data Name='SourceIp'>{victim.ip}</Data>" in ev.body
    fw = app.renderer.render("fortigate", "traffic_forward", {"src_host": victim, "dst_ip": "203.0.113.9"})[0]
    assert f"srcip={victim.ip} " in fw.body and "dstip=203.0.113.9 " in fw.body


def test_unknown_user_string_is_accepted(app):
    ev = app.renderer.render("windows_security", "logon_4624", {"user": "brand_new_admin", "privileged": True})
    assert len(ev) == 2 and "brand_new_admin" in ev[0].body


def test_rfc5424(app):
    ev = app.renderer.render("linux_auth", "cron_session")[0]
    assert re.match(r"^<\d+>1 \d{4}-\d{2}-\d{2}T\S+ \S+ CRON \d+ - - ", fmt_rfc5424(ev))


def test_country_is_stable_per_ip(app):
    ip = "195.229.140.36"
    countries = set()
    for t, var in (("traffic_inbound_deny", "src_ip"), ("ips_attack", "src_ip"), ("vpn_login_fail", "remip"),
                   ("vpn_tunnel_up", "remip")):
        for _ in range(5):
            body = app.renderer.render("fortigate", t, {var: ip})[0].body
            countries.add(re.search(r'srccountry="([^"]+)"', body).group(1))
    assert len(countries) == 1 and "Reserved" not in countries
    assert app.renderer.helpers.geo("10.10.20.5") == "Reserved"


def test_samples_command_writes_every_source(tmp_path):
    from loggen.cli import main
    assert main(["-c", str(ROOT / "config" / "generator.yml"), "--seed", "7", "samples", "--out", str(tmp_path), "-n", "1"]) == 0
    folders = {p.name for p in tmp_path.iterdir()}
    assert {"fortigate", "linux_auditd", "windows_security", "entra_audit", "m365_audit"} <= folders
    assert (tmp_path / "linux_auditd" / "audit.log").read_text().startswith("node=")
    assert (tmp_path / "windows_security" / "security.json.log").exists()
    assert (tmp_path / "aws_cloudtrail" / "examples.pretty.json").exists()


def test_sysmon_registry_events_match_real_layout(app):
    """Field order, Version/Task and EventType as in real Sysmon 15 XML (splunk/attack_data, OTRF): EID 12 has no
    Details; the baseline has no CreateKey (sysmon-modular and SwiftOnSecurity exclude it)."""
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    spec = app.renderer.sources["windows_sysmon"]
    assert spec.weights.get("registry_set_13") and spec.weights.get("registry_object_12")
    seen = set()
    for tpl, eid, order in (("registry_set_13", 13, ["RuleName", "EventType", "UtcTime", "ProcessGuid", "ProcessId",
                                                     "Image", "TargetObject", "Details", "User"]),
                            ("registry_object_12", 12, ["RuleName", "EventType", "UtcTime", "ProcessGuid", "ProcessId",
                                                        "Image", "TargetObject", "User"])):
        kinds = ["recentdocs", "network", "run_key", "service", "task"] if eid == 13 else ["task", "run_value"]
        for i in range(60):
            root = ET.fromstring(app.renderer.render("windows_sysmon", tpl, {"kind": kinds[i % len(kinds)]})[0].body)
            sysm = root.find(f"{ns}System")
            assert (sysm.find(f"{ns}EventID").text, sysm.find(f"{ns}Version").text, sysm.find(f"{ns}Task").text) == (str(eid), "2", str(eid))
            data = {d.get("Name"): d.text for d in root.iter(f"{ns}Data")}
            assert list(data) == order
            assert data["EventType"] in (("SetValue",) if eid == 13 else ("DeleteKey", "DeleteValue"))
            assert re.match(r"^HK(LM\\(SOFTWARE|System)\\|U\\S-1-5-21-[\d-]+\\Software\\)", data["TargetObject"]), data["TargetObject"]
            assert data["User"] in ("NT AUTHORITY\\SYSTEM", "NT AUTHORITY\\LOCAL SERVICE") or re.match(r"^[A-Z0-9]+\\\w+$", data["User"])
            if eid == 13:
                assert re.match(r"^(DWORD \(0x[0-9a-f]{8}\)|Binary Data|\S.*)$", data["Details"])
            seen.add(data["Image"].split("\\")[-1])
    assert {"services.exe", "svchost.exe", "explorer.exe", "OneDrive.exe", "msedge.exe"} <= seen
    # persistence-looking writes (T1547.001 / T1053 rule names) stay rare next to RecentDocs, like on real hosts
    w = spec.weights
    assert (w["registry_set_13"] + w["registry_object_12"]) / sum(w.values()) < 0.05


SEC_ORDER = {
    4662: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectServer", "ObjectType",
           "ObjectName", "OperationType", "HandleId", "AccessList", "AccessMask", "Properties", "AdditionalInfo",
           "AdditionalInfo2"],
    5136: ["OpCorrelationID", "AppCorrelationID", "SubjectUserSid", "SubjectUserName", "SubjectDomainName",
           "SubjectLogonId", "DSName", "DSType", "ObjectDN", "ObjectGUID", "ObjectClass", "AttributeLDAPDisplayName",
           "AttributeSyntaxOID", "AttributeValue", "OperationType"],
    4771: ["TargetUserName", "TargetSid", "ServiceName", "TicketOptions", "Status", "PreAuthType", "IpAddress", "IpPort",
           "CertIssuerName", "CertSerialNumber", "CertThumbprint"],
    4724: ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName",
           "SubjectLogonId"],
    4738: ["Dummy", "TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName",
           "SubjectDomainName", "SubjectLogonId", "PrivilegeList", "SamAccountName", "DisplayName", "UserPrincipalName",
           "HomeDirectory", "HomePath", "ScriptPath", "ProfilePath", "UserWorkstations", "PasswordLastSet",
           "AccountExpires", "PrimaryGroupId", "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl",
           "UserParameters", "SidHistory", "LogonHours"],
    5140: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectType", "IpAddress", "IpPort",
           "ShareName", "ShareLocalPath", "AccessMask", "AccessList"],
    5145: ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectType", "IpAddress", "IpPort",
           "ShareName", "ShareLocalPath", "RelativeTargetName", "AccessMask", "AccessList", "AccessReason"],
}
SEC_ORDER[5137] = SEC_ORDER[5136][:11]
SEC_ORDER[5141] = SEC_ORDER[5137] + ["TreeDelete"]
SEC_ORDER[4725] = SEC_ORDER[4724]
SEC_ORDER[4726] = SEC_ORDER[4724] + ["PrivilegeList"]
# (Version, Task) as in the real captures
SEC_HEADER = {4662: ("0", "14080"), 5136: ("0", "14081"), 5137: ("0", "14081"), 5141: ("0", "14081"),
              4771: ("0", "14339"), 4724: ("0", "13824"), 4725: ("0", "13824"), 4726: ("0", "13824"),
              4738: ("0", "13824"), 5140: ("1", "12808"), 5145: ("0", "12811")}


def _sec_events(app, tpl, vars=None):
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    out = []
    for ev in app.renderer.render("windows_security", tpl, vars or {}):
        assert "\n" not in ev.body
        root = ET.fromstring(ev.body)
        sysm = root.find(f"{ns}System")
        eid = int(sysm.find(f"{ns}EventID").text)
        assert (sysm.find(f"{ns}Version").text, sysm.find(f"{ns}Task").text) == SEC_HEADER[eid], eid
        data = {d.get("Name"): d.text or "" for d in root.iter(f"{ns}Data")}
        assert list(data) == SEC_ORDER[eid], eid
        out.append((eid, data))
    return out


def test_windows_security_ad_events_match_real_layout(app):
    """DS Access, Account Management, Kerberos and File Share events: field order, Version/Task, multi-line values
    and pairing as in real captures (splunk/attack_data); the baseline never looks like an attack."""
    spec = app.renderer.sources["windows_security"]
    domain_objects, machine_sids = set(), {}
    for _ in range(40):
        for eid, d in _sec_events(app, "ds_replication_4662"):
            assert d["SubjectUserName"].endswith("$") and d["AccessMask"] == "0x100"
            machine_sids[d["SubjectUserName"]] = d["SubjectUserSid"]
            assert re.fullmatch(r"%%7688\n\t\t\{1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2\}\n\t\{19195a5b-6da0-11d0-afd3-00c04fd930c9\}\n", d["Properties"])
            domain_objects.add(d["ObjectName"])
        evs = _sec_events(app, "ds_change_5136")
        assert len({d["OpCorrelationID"] for _, d in evs}) == 1
        for eid, d in evs:
            if eid == 5136:
                assert d["AttributeLDAPDisplayName"] in ("title", "telephoneNumber", "department", "description", "manager", "versionNumber")
                assert "31B2F340" not in d["ObjectDN"] and "6AC1786C" not in d["ObjectDN"]
        assert [d["OperationType"] for _, d in evs if _ == 5136] in ([], ["%%14674"], ["%%14675", "%%14674"])
        acct = _sec_events(app, "user_changed_4738")
        assert [e for e, _ in acct] in ([4724, 4738], [4725, 4738], [4726])
        if acct[0][0] in (4725, 4726):  # offboarding hits departed accounts, never users who keep logging on
            assert app.inv.user(acct[0][1]["TargetUserName"]) is None
        for _eid, d in _sec_events(app, "share_access_5140"):
            assert d["ShareName"].startswith("\\\\*\\")
        _sec_events(app, "share_object_5145")
        (_e, d), = _sec_events(app, "kerberos_preauth_failed_4771")
        assert d["Status"] in ("0x18", "0x17", "0x12") and d["ServiceName"].startswith("krbtgt/")
    assert len(domain_objects) == 1
    assert len(machine_sids) == 2 and len(set(machine_sids.values())) == 2  # one SID per DC account
    # scenario entities turn '0x..' logon ids into ints; the events still carry hex
    (_e, d), = _sec_events(app, "share_access_5140", {"lid": 0x1A2B3C})
    assert d["SubjectLogonId"] == "0x1a2b3c"
    # scenario variants
    dcsync = _sec_events(app, "ds_replication_4662", {"actor": "jmartin", "rights": ["changes", "changes_all", "filtered"]})
    assert [d["SubjectUserName"] for _, d in dcsync] == ["jmartin"] * 3
    spn = _sec_events(app, "ds_change_5136", {"kind": "spn_add", "spn": "HTTP/web01"})
    assert [(d["AttributeLDAPDisplayName"], d["AttributeValue"], d["OperationType"]) for _, d in spn] == [("servicePrincipalName", "HTTP/web01", "%%14674")]
    (_e, d), = _sec_events(app, "user_changed_4738", {"kind": "no_preauth"})
    assert (d["OldUacValue"], d["NewUacValue"], d["UserAccountControl"]) == ("0x10", "0x10010", "\n\t\t%%2096")
    (_e, d4725), (_e, d) = _sec_events(app, "user_changed_4738", {"kind": "disable"})
    assert (d["OldUacValue"], d["NewUacValue"], d["UserAccountControl"]) == ("0x10", "0x11", "\n\t\t%%2080")
    (_e, d), = _sec_events(app, "share_object_5145", {"kind": "gpo"})
    assert (d["AccessMask"], d["AccessList"]) == ("0x120089", "%%1538\n\t\t\t\t%%1541\n\t\t\t\t%%4416\n\t\t\t\t%%4419\n\t\t\t\t%%4423\n\t\t\t\t")
    assert d["AccessReason"].startswith("%%1538:\t%%1804\n\t\t\t\t%%1541:\t%%1801\tD:(A;;0x1200a9;;;WD)\n\t\t\t\t")
    (_e, d), = _sec_events(app, "share_object_5145", {"kind": "pipe", "share": "ADMIN$", "target_name": "PSEXESVC.exe", "mask": 2})
    assert (d["ShareName"], d["ShareLocalPath"], d["AccessList"], d["AccessReason"]) == ("\\\\*\\ADMIN$", "\\??\\C:\\Windows", "%%4417\n\t\t\t\t", "-")
    # helpdesk account changes stay far below ESCU's >5 accounts / 10 min thresholds at the 3 events/s peak
    w = spec.weights
    assert w["user_changed_4738"] / sum(w.values()) * 3 * 600 < 1.5
