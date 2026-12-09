"""Cloud sources: native JSON schemas, consistent identities/IDs/geo, attack stories."""
import asyncio
import json
import re

import pytest

from loggen.geo import HOSTING_BY_CC
from loggen.inventory import Inventory

CLOUD = ["aws_cloudtrail", "gcp_audit", "azure_activity", "entra_signin", "entra_audit", "m365_audit"]
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def records(app, source, n=20, **vars):
    out = []
    for t in sorted(app.renderer.sources[source].weights):
        for _ in range(n):
            for ev in app.renderer.render(source, t, vars or None):
                assert "\n" not in ev.body
                out.append(json.loads(ev.body))
    return out


@pytest.mark.parametrize("source", CLOUD)
def test_every_cloud_template_renders_json(app, source):
    spec = app.renderer.sources[source]
    for t in sorted(p.stem for p in spec.dir.glob("*.j2")):
        for _ in range(10):
            for ev in app.renderer.render(source, t):
                json.loads(ev.body)


def test_cloudtrail_schema(app, inv):
    ids = {a.id for a in inv.cloud.aws_accounts}
    for r in records(app, "aws_cloudtrail", 30):
        assert r["eventVersion"] == "1.11"
        assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", r["eventTime"])
        assert r["eventSource"].endswith(".amazonaws.com")
        assert r["recipientAccountId"] in ids and UUID.match(r["eventID"])
        assert r["eventType"] in ("AwsApiCall", "AwsConsoleSignIn")
        assert r["eventCategory"] in ("Management", "Data") and isinstance(r["readOnly"], bool)
        ui = r["userIdentity"]
        assert ui["type"] in ("AssumedRole", "IAMUser", "AWSService", "WebIdentityUser")
        if ui["type"] == "AssumedRole":
            assert ui["arn"].startswith(f"arn:aws:sts::{ui['accountId']}:assumed-role/")
            assert ui["principalId"].startswith("AROA") and ui["principalId"].split(":")[0] == \
                ui["sessionContext"]["sessionIssuer"]["principalId"]
        if r["eventName"] == "ConsoleLogin":
            assert r["responseElements"]["ConsoleLogin"] in ("Success", "Failure")
            assert r["additionalEventData"]["MFAUsed"] in ("Yes", "No")
        if r["eventCategory"] == "Data":
            assert r["managementEvent"] is False and r["resources"][-1]["type"] == "AWS::S3::Bucket"


def test_sso_principal_ids_are_stable(app, inv):
    acct = inv.cloud.aws_accounts[0]
    user = inv.users_where(admin=True)[0]
    h = app.renderer.helpers
    a = h.aws_identity(acct, user=user, role="AdministratorAccess")
    b = h.aws_identity(acct, user=user, role="AdministratorAccess")
    assert a["principalId"] == b["principalId"] and a["arn"] == b["arn"]
    assert a["accessKeyId"] != b["accessKeyId"]          # temporary credentials change per session
    assert a["arn"].endswith(f"/{user.email}")


def test_gcp_audit_schema(app, inv):
    projects = {p.id for p in inv.cloud.gcp_projects}
    for r in records(app, "gcp_audit", 60):
        p = r["protoPayload"]
        assert p["@type"] == "type.googleapis.com/google.cloud.audit.AuditLog"
        m = re.match(r"^projects/([^/]+)/logs/cloudaudit\.googleapis\.com%2F(activity|data_access)$", r["logName"])
        assert m and m.group(1) in projects
        assert r["resource"]["labels"]["project_id"] == m.group(1)
        assert p["authorizationInfo"][0]["permissionType"] in ("ADMIN_READ", "ADMIN_WRITE", "DATA_READ", "DATA_WRITE")
        assert (m.group(2) == "activity") == (p["authorizationInfo"][0]["permissionType"] == "ADMIN_WRITE")
        who = p["authenticationInfo"]["principalEmail"]
        assert who.endswith(inv.email_domain) or who.endswith("gserviceaccount.com")
        assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z$", r["timestamp"])


def test_azure_activity_start_and_result_share_correlation(app, inv):
    subs = {s.id for s in inv.cloud.azure_subscriptions}
    for _ in range(30):
        start, end = [json.loads(e.body) for e in app.renderer.render("azure_activity", "operation")]
        assert start["resultType"] == "Start" and end["resultType"] in ("Success", "Failure")
        assert start["correlationId"] == end["correlationId"]
        assert start["resourceId"] == start["resourceId"].upper()
        assert start["resourceId"].split("/")[2].lower() in subs
        assert start["operationName"] == start["identity"]["authorization"]["action"].upper()
        assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$", start["time"])
        assert start["identity"]["claims"]["http://schemas.microsoft.com/identity/claims/tenantid"] == inv.cloud.tenant_id


def test_entra_signin_schema_and_geo(app, inv):
    h = app.renderer.helpers
    for r in records(app, "entra_signin", 80):
        p = r["properties"]
        assert r["category"] == "SignInLogs" and r["tenantId"] == inv.cloud.tenant_id
        assert r["resultType"] == str(p["status"]["errorCode"])
        assert p["userPrincipalName"].endswith("@" + inv.email_domain)
        assert p["location"]["countryOrRegion"] == h.geo_cc(p["ipAddress"]) == r["location"]
        if p["ipAddress"] in inv.egress_ips or p["ipAddress"] == h.home_ip(h.get_user(p["userPrincipalName"].split("@")[0])):
            assert p["location"]["countryOrRegion"] == inv.country       # office and home are in the company country
        assert (p["status"]["errorCode"] == 0) == (p["conditionalAccessStatus"] == "success")


def test_entra_audit_schema(app, inv):
    t = inv.cloud.tenant_id
    pid = re.compile(r"^(Directory|IAMUX|SSPR|Invited Users)_[0-9a-f-]{36}_[A-Z0-9]{5}_\d+$")
    for r in records(app, "entra_audit", 15):
        assert list(r)[:5] == ["time", "resourceId", "operationName", "operationVersion", "category"]
        assert r["category"] == "AuditLogs" and r["tenantId"] == t and r["Level"] == 4 and r["durationMs"] == 0
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z", r["time"])
        p = r["properties"]
        assert pid.match(p["id"]) and p["correlationId"] == r["correlationId"] in p["id"]
        assert p["activityDateTime"].endswith("+00:00") and not p["activityDateTime"][:-6].endswith("0")
        assert r["time"][:19] == p["activityDateTime"][:19] and p["activityDisplayName"] == r["operationName"]
        assert ("identity" in r) == ("app" in p["initiatedBy"])
        for tr in p["targetResources"]:
            assert tr["administrativeUnits"] == []
            for m in tr["modifiedProperties"]:  # values are JSON-encoded strings (or null)
                for v in (m["oldValue"], m["newValue"]):
                    assert v is None or isinstance(json.loads(v), (str, list, dict, bool))
        if "user" in p["initiatedBy"]:
            u = p["initiatedBy"]["user"]
            owner = next(x for x in inv.users if x.email == u["userPrincipalName"])
            assert u["id"] == inv.cloud.object_id(owner.sam)


def test_entra_consent_story(app, fast_sleep):
    events = []
    app.runner.emit = events.append
    rec = asyncio.run(app.runner.run(app.scenarios["entra_oauth_consent_phishing"]))
    ents = rec["entities"]
    audit = [json.loads(e.body) for e in events if e.source == "entra_audit"]
    assert [r["operationName"] for r in audit] == ["Add service principal", "Add delegated permission grant",
                                                    "Add app role assignment grant to user", "Consent to application"]
    assert len({r["correlationId"] for r in audit}) == 1
    nums = [int(r["properties"]["id"].rsplit("_", 1)[1]) for r in audit]
    assert nums == sorted(nums) and len({r["properties"]["id"].split("_")[2] for r in audit}) == 1
    consent = audit[-1]["properties"]["targetResources"][0]
    assert consent["displayName"] == ents["app_name"]
    perms = next(m for m in consent["modifiedProperties"] if m["displayName"] == "ConsentAction.Permissions")
    assert "Mail.Read" in perms["newValue"] and "ConsentType: Principal" in perms["newValue"]
    mail = [json.loads(e.body) for e in events if e.source == "m365_audit"]
    assert mail and all(m["ClientAppId"] == ents["app_id"] for m in mail)


def test_entra_app_persistence_story(app, fast_sleep):
    events = []
    app.runner.emit = events.append
    rec = asyncio.run(app.runner.run(app.scenarios["entra_app_credential_persistence"]))
    ops = [json.loads(e.body)["operationName"] for e in events if e.source == "entra_audit"]
    assert ops == ["Update application – Certificates and secrets management ", "Add owner to application",
                   "Add app role assignment to service principal", "Add member to role"]
    grant = next(json.loads(e.body) for e in events if e.source == "entra_audit" and "app role" in e.body)
    props = {m["displayName"]: m["newValue"] for m in grant["properties"]["targetResources"][0]["modifiedProperties"]}
    assert props["AppRole.Value"] == '"Mail.Read"' and props["ServicePrincipal.DisplayName"] == json.dumps(rec["entities"]["app"]["name"])


def test_m365_common_schema(app, inv):
    for r in records(app, "m365_audit", 30):
        assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$", r["CreationTime"])
        assert r["OrganizationId"] == inv.cloud.tenant_id and UUID.match(r["Id"])
        assert r["RecordType"] in (1, 2, 6, 15, 50)
        assert r["Workload"] in ("SharePoint", "OneDrive", "Exchange", "AzureActiveDirectory")
        assert r["UserId"].endswith("@" + inv.email_domain)


def test_cloud_ids_stable_per_company(inv):
    raw = inv.raw
    same = Inventory(raw, ident=inv.identity)
    assert [a.id for a in same.cloud.aws_accounts] == [a.id for a in inv.cloud.aws_accounts]
    assert same.cloud.tenant_id == inv.cloud.tenant_id
    assert [p.id for p in same.cloud.gcp_projects] == [p.id for p in inv.cloud.gcp_projects]
    other = Inventory(raw, ident={**inv.identity, "domain": "other.local", "code": "OTHER"})
    assert other.cloud.tenant_id != inv.cloud.tenant_id
    assert all(len(a.id) == 12 and a.id.isdigit() for a in inv.cloud.aws_accounts)


def test_geo_pins(app, inv):
    h = app.renderer.helpers
    u = inv.users_where()[0]
    assert h.home_ip(u) == h.home_ip(u) and h.geo_cc(h.home_ip(u)) == inv.country
    assert all(h.geo_cc(ip) == inv.country for ip in inv.egress_ips)
    ip = h.ext_ip("RU", hosting=True)
    assert h.geo_cc(ip) == "RU" and h.geo(ip) == "Russian Federation"
    assert (h.asn(ip)["number"], h.asn(ip)["org"]) in HOSTING_BY_CC["RU"]


@pytest.fixture()
def fast_sleep(monkeypatch):
    real = asyncio.sleep

    async def short(d, *a, **k):
        return await real(0)
    monkeypatch.setattr(asyncio, "sleep", short)


def test_mfa_fatigue_story_is_consistent(app, fast_sleep):
    events = []
    app.runner.emit = events.append
    rec = asyncio.run(app.runner.run(app.scenarios["entra_mfa_fatigue_bec"]))
    victim = rec["entities"]["victim"]["email"]
    recs = [(e.source, json.loads(e.body)) for e in events]
    signins = [r for s, r in recs if s == "entra_signin"]
    assert [r["resultType"] for r in signins][-1] == "0"
    assert sum(r["resultType"] == "500121" for r in signins) >= 5
    ip = signins[-1]["callerIpAddress"]
    assert all(r["properties"]["userPrincipalName"] == victim for r in signins)
    m365 = [r for s, r in recs if s == "m365_audit"]
    assert all(r["UserId"] == victim for r in m365)
    assert all(ip in (r.get("ClientIP") or r.get("ClientIPAddress")) for r in m365)
    rule = next(r for r in m365 if r["Operation"] == "New-InboxRule")
    assert any(p["Name"] == "ForwardTo" for p in rule["Parameters"])
    assert app.renderer.helpers.geo_cc(ip) != app.inv.country
    reg = [r for s, r in recs if s == "entra_audit"]
    assert [r["operationName"] for r in reg] == ["User started security info registration", "User registered security info"]
    assert all(r["callerIpAddress"] == ip and r["properties"]["initiatedBy"]["user"]["userPrincipalName"] == victim for r in reg)


def test_aws_persistence_story(app, fast_sleep):
    events = []
    app.runner.emit = events.append
    rec = asyncio.run(app.runner.run(app.scenarios["aws_iam_persistence"]))
    recs = [json.loads(e.body) for e in events]
    names = [r["eventName"] for r in recs]
    assert names.index("CreateUser") < names.index("AttachUserPolicy") < names.index("CreateAccessKey")
    assert names[-1] == "ConsoleLogin"
    new_user = rec["entities"]["new_user"]
    login = recs[-1]
    assert login["userIdentity"]["userName"] == new_user and login["additionalEventData"]["MFAUsed"] == "No"
    assert len({r["sourceIPAddress"] for r in recs}) == 1
