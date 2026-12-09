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
SQUID = re.compile(r"^\d{10}\.\d{3} +\d+ \d+\.\d+\.\d+\.\d+ [A-Z_]+/\d{3} \d+ [A-Z]+ \S+ \S+ [A-Z_]+/\S+ \S+$")
NGINX = re.compile(r'^\S+ - \S+ \[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] "[A-Z]+ \S+ HTTP/[\d.]+" '
                   r'\d{3} \d+ "[^"]*" "[^"]*"$')
KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


def all_templates(app, source):
    spec = app.renderer.sources[source]
    return sorted(p.stem for p in spec.dir.glob("*.j2"))


@pytest.mark.parametrize("source", ["fortigate", "linux_auth", "linux_auditd", "squid", "nginx", "windows_security",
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


def test_squid_and_nginx_format(app):
    for _ in range(50):
        sq = app.renderer.render("squid", "access")[0].body
        assert SQUID.match(sq), sq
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
