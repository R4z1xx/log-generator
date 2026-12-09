from datetime import datetime, timedelta, timezone

from loggen.replay import Dataset, EntityMap, _parse_line, schedule
from loggen.timeutil import parse_iso, shift_text

SAMPLE = [
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'/><EventID>4648</EventID><Version>0</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2022-09-08T21:31:25.569442100Z'/><EventRecordID>336496</EventRecordID><Correlation/><Execution ProcessID='644' ThreadID='1808'/><Channel>Security</Channel><Computer>win-host-mvelazco-02713-447.attackrange.local</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>ATTACKRANGE\\REED_LARSEN</Data><Data Name='SubjectUserName'>reed_larsen</Data><Data Name='SubjectDomainName'>ATTACKRANGE</Data><Data Name='TargetUserName'>OLLIE_BAXTER</Data><Data Name='TargetServerName'>win-dc-mvelazco-02713-392.attackrange.local</Data><Data Name='IpAddress'>10.0.1.14</Data></EventData></Event>",
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>3</EventID><Version>5</Version><Level>4</Level><Task>3</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2022-09-08T21:32:25.000000000Z'/><EventRecordID>1</EventRecordID><Correlation/><Execution ProcessID='1' ThreadID='2'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>win-host-mvelazco-02713-447.attackrange.local</Computer><Security/></System><EventData><Data Name='UtcTime'>2022-09-08 21:32:24.999</Data><Data Name='User'>ATTACKRANGE\\reed_larsen</Data><Data Name='SourceIp'>10.0.1.15</Data><Data Name='SourceHostname'>win-host-mvelazco-02713-447.attackrange.local</Data><Data Name='DestinationIp'>10.0.1.14</Data></EventData></Event>",
    "03/01/2021 07:38:43 PM",  # multiline WinEventLog text: must be skipped
]


def _records():
    ds = Dataset(name="t", files=[])
    return [r for r in (_parse_line(line, ds) for line in SAMPLE) if r]


def test_shift_preserves_format():
    d = timedelta(days=1000, seconds=3)
    out = shift_text("a='2022-09-08T21:31:25.569442100Z' b=2022-09-08 21:32:24.999 c=2020-08-07T14:32:25.358Z", d)
    assert "a='2025-06-04T21:31:28.569442100Z'" in out
    assert "b=2025-06-04 21:32:27.999" in out
    assert "c=2023-05-04T14:32:28.358Z" in out


def test_parse_skips_non_xml():
    assert len(_records()) == 2


def test_schedule_compresses_gaps():
    recs = _records()
    start = datetime(2030, 1, 1, tzinfo=timezone.utc)
    t = schedule(recs, start, max_gap=5, speed=1)
    assert t[0] == start and (t[1] - t[0]).total_seconds() == 5


def test_entity_map_is_deterministic_and_complete(inv):
    recs = _records()
    a, b = EntityMap(inv, salt="x"), EntityMap(inv, salt="x")
    a.build(recs)
    b.build(recs)
    assert a.literals == b.literals
    rw = a.rewriter()
    out = "".join(rw(r.raw) for r in recs)
    for leaked in ("attackrange", "ATTACKRANGE", "mvelazco", "reed_larsen", "REED_LARSEN", "10.0.1.14", "10.0.1.15"):
        assert leaked not in out, leaked
    assert f"{inv.netbios_domain}\\" in out
    assert inv.domain in out
    host = a.hosts["win-host-mvelazco-02713-447"]
    assert f"<Computer>{host.fqdn}</Computer>" in out
    assert f"<Data Name='SourceIp'>{host.ip}</Data>" in out      # host/IP pairing from Sysmon
    assert a.hosts["win-dc-mvelazco-02713-392"].role == "domain_controller"


def test_victim_and_user_pins(inv):
    victim = inv.hosts_where(role="workstation")[10]
    user = inv.users_where()[5]
    em = EntityMap(inv, pins={"victim": victim, "user": user})
    em.build(_records())
    out = em.rewriter()(_records()[0].raw)
    assert f"<Computer>{victim.fqdn}</Computer>" in out
    assert f"<Data Name='SubjectUserName'>{user.sam}</Data>" in out


def test_parse_iso():
    assert parse_iso("2022-09-08T21:31:25.569442100Z").microsecond == 569442
    assert parse_iso("2026-01-01T00:00:00+02:00").utcoffset() == timedelta(hours=2)
