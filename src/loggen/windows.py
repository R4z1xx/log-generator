"""Windows event helpers: XML <-> NXLog-style flat JSON.

XML is the canonical form (what Windows renders, what Splunk's XmlWinEventLog and Beats'
decode_xml_wineventlog processor consume). JSON mode emits the flat field layout produced by
NXLog's im_msvistalog (also the layout of OTRF/Mordor datasets), which many SIEM parsers accept.
"""

from __future__ import annotations

import json
import re
from datetime import timezone
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from .timeutil import parse_iso

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_COMPUTER_RE = re.compile(r"<Computer>([^<]*)</Computer>")
_PROVIDER_RE = re.compile(r"<Provider Name=['\"]([^'\"]+)['\"]")

LEVELS = {"0": ("INFO", 2), "1": ("CRITICAL", 5), "2": ("ERROR", 4), "3": ("WARNING", 3),
          "4": ("INFO", 2), "5": ("VERBOSE", 1)}


def xml_info(line: str) -> dict[str, str]:
    """Cheap regex extraction used on the hot path."""
    out: dict[str, str] = {}
    m = _COMPUTER_RE.search(line)
    if m:
        out["computer"] = m.group(1)
    m = _PROVIDER_RE.search(line)
    if m:
        out["provider"] = m.group(1)
    return out


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1]


def parse_xml(line: str) -> dict:
    root = ET.fromstring(line)
    system: dict[str, str] = {}
    data: dict[str, str] = {}
    for child in root:
        name = _local(child.tag)
        if name == "System":
            for el in child:
                tag = _local(el.tag)
                if tag == "Provider":
                    system["SourceName"] = el.get("Name", "")
                    if el.get("Guid"):
                        system["ProviderGuid"] = el.get("Guid")
                elif tag == "TimeCreated":
                    system["SystemTime"] = el.get("SystemTime", "")
                elif tag == "Execution":
                    system["ProcessID"] = el.get("ProcessID", "")
                    system["ThreadID"] = el.get("ThreadID", "")
                elif tag == "Security":
                    if el.get("UserID"):
                        system["UserID"] = el.get("UserID")
                elif tag == "Correlation":
                    if el.get("ActivityID"):
                        system["ActivityID"] = el.get("ActivityID")
                else:
                    system[tag] = el.text or ""
        elif name in ("EventData", "UserData"):
            for i, el in enumerate(child.iter()):
                if el is child:
                    continue
                if _local(el.tag) == "Data":
                    key = el.get("Name") or f"Data{i}"
                    data[key] = el.text or ""
                elif el.text and el.text.strip() and len(el) == 0:
                    data[_local(el.tag)] = el.text
    return {"system": system, "data": data}


def xml_to_json(line: str) -> str:
    try:
        p = parse_xml(line)
    except ET.ParseError:
        return json.dumps({"Message": line})
    s, d = p["system"], p["data"]
    level = s.get("Level", "4")
    sev, sev_val = LEVELS.get(level, ("INFO", 2))
    t = s.get("SystemTime", "")
    dt = parse_iso(t)
    event_time = dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if dt else t
    out = {
        "EventTime": event_time,
        "Hostname": s.get("Computer", ""),
        "Keywords": s.get("Keywords", ""),
        "EventType": "AUDIT_SUCCESS" if s.get("Keywords", "").startswith("0x802") else
                     "AUDIT_FAILURE" if s.get("Keywords", "").startswith("0x801") else sev,
        "SeverityValue": sev_val,
        "Severity": sev,
        "EventID": int(s["EventID"]) if s.get("EventID", "").isdigit() else s.get("EventID"),
        "SourceName": s.get("SourceName", ""),
        "ProviderGuid": s.get("ProviderGuid", ""),
        "Version": _int(s.get("Version")),
        "Task": _int(s.get("Task")),
        "OpcodeValue": _int(s.get("Opcode")),
        "RecordNumber": _int(s.get("EventRecordID")),
        "ProcessID": _int(s.get("ProcessID")),
        "ThreadID": _int(s.get("ThreadID")),
        "Channel": s.get("Channel", ""),
        "SystemTime": t,
    }
    if s.get("UserID"):
        out["UserID"] = s["UserID"]
    if s.get("ActivityID"):
        out["ActivityID"] = s["ActivityID"]
    for k, v in d.items():
        out.setdefault(k, v)
    return json.dumps(out, ensure_ascii=False)


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return v


_SYSTEM_KEYS = {
    "SourceName", "ProviderGuid", "EventID", "Version", "Level", "Task", "Opcode", "OpcodeValue",
    "Keywords", "RecordNumber", "EventRecordID", "ProcessID", "ThreadID", "Channel", "Hostname",
    "Computer", "UserID", "ActivityID", "SystemTime", "ExecutionProcessID",
}
_META_KEYS = {
    "@timestamp", "@version", "tags", "EventTime", "EventReceivedTime", "EventType", "Severity",
    "SeverityValue", "SourceModuleName", "SourceModuleType", "Message", "Category", "Opcode",
    "AccountType", "AccountName", "Domain", "host", "port", "level", "beat", "agent", "ecs",
}


def json_to_xml(rec: dict, ts: str) -> str:
    """Best-effort conversion of an NXLog/OTRF flat record to the Windows XML schema."""
    def t(v):
        return escape(str(v), {"\r": "&#13;", "\n": "&#10;"})

    def a(v):
        return t(v).replace("'", "&apos;")

    kw = rec.get("Keywords", "0x8000000000000000")
    if isinstance(kw, int) or (isinstance(kw, str) and kw.lstrip("-").isdigit()):
        kw = hex(int(kw) & 0xFFFFFFFFFFFFFFFF)
    exec_pid = rec.get("ExecutionProcessID", rec.get("ProcessID", 0))
    prov = rec.get("SourceName", "")
    guid = rec.get("ProviderGuid", "")
    guid_attr = f" Guid='{a(guid)}'" if guid else ""
    sys_xml = (
        f"<System><Provider Name='{a(prov)}'{guid_attr}/>"
        f"<EventID>{t(rec.get('EventID', ''))}</EventID><Version>{t(rec.get('Version', 0))}</Version>"
        f"<Level>{t(rec.get('Level', 4) if isinstance(rec.get('Level'), int) else 4)}</Level>"
        f"<Task>{t(rec.get('Task', 0))}</Task><Opcode>{t(rec.get('OpcodeValue', 0))}</Opcode>"
        f"<Keywords>{t(kw)}</Keywords>"
        f"<TimeCreated SystemTime='{a(ts)}'/><EventRecordID>{t(rec.get('RecordNumber', 0))}</EventRecordID>"
        f"<Correlation/><Execution ProcessID='{a(exec_pid)}' ThreadID='{a(rec.get('ThreadID', 0))}'/>"
        f"<Channel>{t(rec.get('Channel', ''))}</Channel><Computer>{t(rec.get('Hostname', ''))}</Computer>"
        + (f"<Security UserID='{a(rec['UserID'])}'/>" if rec.get("UserID") else "<Security/>")
        + "</System>"
    )
    data = "".join(
        f"<Data Name='{a(k)}'>{t(v)}</Data>" for k, v in rec.items()
        if k not in _SYSTEM_KEYS and k not in _META_KEYS and not isinstance(v, (dict, list))
    )
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>{sys_xml}"
            f"<EventData>{data}</EventData></Event>")
