"""Cloud estate of the fictitious company: AWS accounts, GCP projects, Azure/Entra tenant, M365.

Everything (account IDs, project numbers, tenant/subscription/object GUIDs, resource names) is derived
from the inventory seed and the company identity, so it is stable for an instance and changes with
a new company. The `cloud:` section of inventory.yml only lists names and who has access.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from typing import Any

B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"     # alphabet of AWS unique IDs (AIDA..., AROA...)
HEX = "0123456789abcdef"


def stable(key: str, n: int = 16, chars: str = B32) -> str:
    """Deterministic pseudo-random string for `key`."""
    out, h = [], hashlib.sha256(key.encode()).digest()
    while len(out) < n:
        out.extend(chars[b % len(chars)] for b in h)
        h = hashlib.sha256(h).digest()
    return "".join(out[:n])


def stable_int(key: str, lo: int, hi: int) -> int:
    return lo + int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big") % (hi - lo + 1)


def stable_uuid(key: str) -> str:
    return str(uuid.UUID(bytes=hashlib.sha256(key.encode()).digest()[:16], version=4))


@dataclass
class AwsAccount:
    name: str
    env: str
    id: str
    regions: list[str]
    buckets: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)          # workload IAM roles
    functions: list[str] = field(default_factory=list)      # Lambda functions
    instances: list[str] = field(default_factory=list)      # EC2 instance IDs
    nat_ips: list[str] = field(default_factory=list)        # public egress of workloads

    @property
    def region(self) -> str:
        return self.regions[0]

    def __str__(self) -> str:
        return self.id


@dataclass
class GcpProject:
    id: str
    env: str
    number: str
    region: str
    buckets: list[str] = field(default_factory=list)
    service_accounts: list[str] = field(default_factory=list)
    instances: list[dict] = field(default_factory=list)     # {name, id, zone}

    def __str__(self) -> str:
        return self.id


@dataclass
class AzureSubscription:
    name: str
    env: str
    id: str
    resource_groups: list[str] = field(default_factory=list)
    vms: list[dict] = field(default_factory=list)           # {rg, name}
    storage_accounts: list[dict] = field(default_factory=list)
    key_vaults: list[dict] = field(default_factory=list)
    web_apps: list[dict] = field(default_factory=list)

    def __str__(self) -> str:
        return self.id


# Public AWS ranges per region (workload NAT egress lives here)
_AWS_PREFIXES = {"eu-west-3": ["13.36.", "15.237.", "35.180."], "eu-west-1": ["34.240.", "52.208.", "54.216."],
                 "us-east-1": ["3.84.", "54.144.", "44.192."], "eu-central-1": ["3.120.", "18.184."]}
_AWS_REGION_CC = {"eu-west-3": "FR", "eu-west-1": "IE", "us-east-1": "US", "eu-central-1": "DE"}

# Well-known first-party Entra application IDs (public, the same in every tenant)
ENTRA_APPS = {
    "Office 365 Exchange Online": "00000002-0000-0ff1-ce00-000000000000",
    "Office 365 SharePoint Online": "00000003-0000-0ff1-ce00-000000000000",
    "Microsoft Teams": "1fec8e78-bce4-4aaf-ab1b-5451cc387264",
    "OfficeHome": "4765445b-32c6-49b0-83e6-1d93765276ca",
    "Microsoft Office": "d3590ed6-52b3-4102-aeff-aad2292ab01c",
    "Azure Portal": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c",
    "Microsoft Azure CLI": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "Microsoft Azure PowerShell": "1950a258-227b-4e31-a9cf-717495945fc2",
    "OneDrive SyncEngine": "ab9b8c07-8f02-4f72-87fa-80105867a763",
    "Microsoft Authentication Broker": "29d9ed98-a469-4536-ade2-f981bc1d605e",
    "Microsoft Outlook": "5d661950-3475-41cd-a2c3-d671a3162bc1",
}
ENTRA_RESOURCES = {
    "Office 365 Exchange Online": "00000002-0000-0ff1-ce00-000000000000",
    "Office 365 SharePoint Online": "00000003-0000-0ff1-ce00-000000000000",
    "Microsoft Graph": "00000003-0000-0000-c000-000000000000",
    "Windows Azure Service Management API": "797f4846-ba00-4fd7-ba43-dac1f8f63013",
    "Microsoft Teams Services": "cc15fd57-2c6c-4117-a88c-83b1d56b4bbe",
}


class Cloud:
    def __init__(self, data: dict[str, Any] | None, seed: int, code: str, domain: str, email_domain: str):
        data = data or {}
        k = f"{seed}:{domain}"
        self.key = k
        code_l = code.lower()

        # ---------------------------------------------------------------- AWS
        aws = data.get("aws") or {}
        self.aws_sso_region = aws.get("sso_region", "eu-west-3")
        self.aws_permission_sets: dict[str, list[str]] = aws.get("permission_sets") or {
            "IT": ["AdministratorAccess", "ReadOnlyAccess"], "Engineering": ["PowerUserAccess", "ReadOnlyAccess"],
            "Finance": ["Billing"]}
        self.aws_iam_users: list[str] = list(aws.get("iam_users") or ["aws-breakglass", "svc-terraform", "svc-backup-s3"])
        accounts = aws.get("accounts") or [{"name": f"{code_l}-prod", "env": "prod", "regions": ["eu-west-3", "eu-west-1"]},
                                           {"name": f"{code_l}-dev", "env": "dev", "regions": ["eu-west-3"]},
                                           {"name": f"{code_l}-security", "env": "security", "regions": ["eu-west-3"]}]
        self.aws_accounts: list[AwsAccount] = []
        for a in accounts:
            name, env = a["name"], a.get("env", "prod")
            aid = str(stable_int(f"{k}:aws:{name}", 100000000000, 999999999999))
            regions = list(a.get("regions") or ["eu-west-3"])
            acct = AwsAccount(name=name, env=env, id=aid, regions=regions)
            if env == "security":
                acct.buckets = [f"{code_l}-cloudtrail-{aid}", f"{code_l}-config-{aid}", f"{code_l}-security-tooling"]
                acct.roles = ["SecurityAudit-Automation", "guardduty-export-role"]
                acct.functions = ["guardduty-to-slack", "config-remediation"]
            else:
                acct.buckets = [f"{code_l}-{env}-{s}" for s in ("data", "backups", "app-assets", "logs", "invoices")]
                acct.roles = ["app-ec2-role", "lambda-orders-processor-role", "eks-node-role", "backup-service-role",
                              "github-actions-deploy"]
                acct.functions = ["orders-processor", "thumbnail-resizer", "nightly-report", "slack-notifier"]
            acct.instances = ["i-0" + stable(f"{k}:ec2:{name}:{i}", 16, HEX) for i in range(6)]
            pre = _AWS_PREFIXES.get(acct.region, ["13.36."])
            acct.nat_ips = [pre[i % len(pre)] + f"{stable_int(f'{k}:nat:{name}:{i}:a', 1, 254)}."
                            f"{stable_int(f'{k}:nat:{name}:{i}:b', 1, 254)}" for i in range(2)]
            self.aws_accounts.append(acct)

        # ---------------------------------------------------------------- GCP
        gcp = data.get("gcp") or {}
        self.gcp_access: list[str] = list(gcp.get("access") or ["IT", "Engineering"])
        projects = gcp.get("projects") or [{"id": f"{code_l}-prod", "env": "prod", "region": "europe-west9"},
                                           {"id": f"{code_l}-data", "env": "prod", "region": "europe-west1"},
                                           {"id": f"{code_l}-dev", "env": "dev", "region": "europe-west9"}]
        self.gcp_projects: list[GcpProject] = []
        for p in projects:
            pid = p["id"]
            if not p.get("exact_id"):  # real project IDs usually carry a random suffix
                pid = f"{pid}-{stable(f'{k}:gcp:{pid}', 6, '0123456789abcdefghijklmnopqrstuvwxyz')}"
            num = str(stable_int(f"{k}:gcp:num:{pid}", 100000000000, 999999999999))
            proj = GcpProject(id=pid, env=p.get("env", "prod"), number=num, region=p.get("region", "europe-west9"))
            proj.buckets = [f"{pid}-{s}" for s in ("data", "exports", "tf-state")]
            proj.service_accounts = [f"{n}@{pid}.iam.gserviceaccount.com" for n in ("app-backend", "data-pipeline", "ci-deployer")]
            proj.service_accounts.append(f"{num}-compute@developer.gserviceaccount.com")
            proj.instances = [{"name": f"{proj.env}-{role}-{i:02d}", "zone": f"{proj.region}-{'abc'[i % 3]}",
                               "id": str(stable_int(f"{k}:gce:{pid}:{role}:{i}", 10**18, 9 * 10**18))}
                              for role in ("app", "worker") for i in range(1, 3)]
            self.gcp_projects.append(proj)

        # ---------------------------------------------------------------- Azure / Entra / M365
        az = data.get("azure") or {}
        m365 = data.get("m365") or {}
        self.tenant_id = stable_uuid(f"{k}:azure:tenant")
        self.tenant_domain = m365.get("tenant_domain", f"{code_l}.onmicrosoft.com")
        self.email_domain = email_domain
        self.azure_location = az.get("location", "francecentral")
        self.azure_access: list[str] = list(az.get("access") or ["IT"])
        subs = az.get("subscriptions") or [{"name": f"{code.upper()}-Production", "env": "prod"},
                                           {"name": f"{code.upper()}-Development", "env": "dev"}]
        self.azure_subscriptions: list[AzureSubscription] = []
        for s in subs:
            env = s.get("env", "prod")
            sub = AzureSubscription(name=s["name"], env=env, id=stable_uuid(f"{k}:azure:sub:{s['name']}"))
            sub.resource_groups = [f"rg-{env}-{r}" for r in ("app", "data", "network", "shared")]
            sub.vms = [{"rg": f"rg-{env}-app", "name": f"vm-{env}-app-{i:02d}"} for i in (1, 2)] + \
                      [{"rg": f"rg-{env}-data", "name": f"vm-{env}-sql-01"}]
            sub.storage_accounts = [{"rg": f"rg-{env}-data", "name": f"st{code_l}{env}{n}"[:24]} for n in ("data", "logs")]
            sub.key_vaults = [{"rg": f"rg-{env}-shared", "name": f"kv-{code_l}-{env}"[:24]}]
            sub.web_apps = [{"rg": f"rg-{env}-app", "name": f"app-{code_l}-{env}-portal"}]
            self.azure_subscriptions.append(sub)
        # Service principals (automation identities) and enterprise apps of the tenant
        self.service_principals = [
            {"name": n, "app_id": stable_uuid(f"{k}:sp:app:{n}"), "object_id": stable_uuid(f"{k}:sp:obj:{n}")}
            for n in az.get("service_principals") or ["sp-github-deploy", "sp-backup-automation", "sp-monitoring"]]
        self.enterprise_apps = {n: stable_uuid(f"{k}:entapp:{n}") for n in
                                ("AWS IAM Identity Center", "Salesforce", "Slack", "GitHub Enterprise Cloud")}
        self.sharepoint_sites = list(m365.get("sharepoint_sites") or
                                     ["Finance", "HR", "Sales", "Engineering", "Marketing", "Legal", "IT", "AllCompany"])

    # ------------------------------------------------------------------ lookups
    def aws_account(self, env_or_name: str | None = None) -> AwsAccount | None:
        for a in self.aws_accounts:
            if env_or_name in (a.env, a.name, a.id):
                return a
        return None

    def gcp_project(self, env_or_id: str | None = None) -> GcpProject | None:
        for p in self.gcp_projects:
            if env_or_id in (p.env, p.id) or (env_or_id and p.id.startswith(env_or_id)):
                return p
        return None

    def azure_subscription(self, env_or_name: str | None = None) -> AzureSubscription | None:
        for s in self.azure_subscriptions:
            if env_or_name in (s.env, s.name, s.id):
                return s
        return None

    def object_id(self, who: str) -> str:
        """Entra object ID of a user (by sam/UPN) or a named principal."""
        return stable_uuid(f"{self.key}:entra:obj:{who.lower()}")

    def puid(self, who: str) -> str:
        """Microsoft account PUID, as seen in M365 UserKey fields."""
        return "1003" + stable(f"{self.key}:puid:{who.lower()}", 12, "0123456789ABCDEF")

    def region_country(self, region: str) -> str:
        return _AWS_REGION_CC.get(region, "US")
