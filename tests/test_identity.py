import json
import re

from loggen import identity


def test_random_identity_is_persisted_and_reused(tmp_path):
    a = identity.load_or_create(tmp_path)
    b = identity.load_or_create(tmp_path)
    assert a == b
    saved = json.loads((tmp_path / "identity.json").read_text())
    assert saved["name"] == a["name"] and "created" in saved


def test_new_identity_replaces_file(tmp_path):
    first = identity.load_or_create(tmp_path)
    for _ in range(20):  # random: retry the (very unlikely) same pick
        new = identity.load_or_create(tmp_path, force_new=True)
        if new != first:
            break
    assert new != first
    assert identity.load_or_create(tmp_path) == new


def test_create_race_has_one_winner(tmp_path):
    p = tmp_path / "identity.json"
    assert identity._write_atomic(p, {"name": "A"}) is True
    assert identity._write_atomic(p, {"name": "B"}) is False
    assert json.loads(p.read_text())["name"] == "A"


def test_generated_names_fit_netbios():
    for _ in range(500):
        ident = identity.generate()
        assert 1 <= len(ident["code"]) <= 6 and ident["code"].isalpha()
        assert len(f"{ident['code']}-WKS-001") <= 15
        assert ident["domain"].endswith(".local") and ident["netbios"] == ident["code"]


def test_fixed_name_and_overrides(tmp_path):
    ident = identity.resolve({"name": "Globex Corporation", "domain": "corp.globex.example"}, tmp_path)
    assert ident["name"] == "Globex Corporation" and ident["code"] == "GLOBEX"
    assert ident["domain"] == "corp.globex.example" and ident["email_domain"] == "globex-corporation.com"
    assert not (tmp_path / "identity.json").exists()  # fixed names are not persisted


def test_tokens_substituted():
    ident = identity.derive("Velix Pharma")
    data = {"hosts": [{"name": "{CODE}-DC01"}, {"name": "{code}-proxy01", "fqdn": "www.{public_domain}"}]}
    out = identity.substitute(data, ident)
    assert out["hosts"][0]["name"] == "VELIX-DC01"
    assert out["hosts"][1] == {"name": "velix-proxy01", "fqdn": "www.velix-pharma.com"}


def test_whole_inventory_follows_identity(app):
    inv = app.inv
    code = inv.code
    assert all(h.name.upper().startswith(code + "-") for h in inv.hosts)
    assert all(h.fqdn.endswith(inv.domain) for h in inv.hosts if h.role != "web_server")
    assert all(u.email.endswith("@" + inv.email_domain) for u in inv.users)
    # nothing from the old hard-coded company leaks into any template output
    for name, spec in app.renderer.sources.items():
        for t in (p.stem for p in spec.dir.glob("*.j2")):
            for ev in app.renderer.render(name, t):
                assert not re.search(r"acme", ev.body, re.I), f"{name}/{t}: {ev.body[:200]}"
