import asyncio

import pytest

from loggen.scenarios import dry_run


def test_config_validates(app):
    assert app.validate() == []


def test_every_scenario_dry_runs(app):
    for sc in app.scenarios.values():
        assert dry_run(sc, app.renderer) == [], sc.name


def test_inventory_is_deterministic(app):
    from loggen.engine import App
    other = App(app.cfg["paths"]["inventory"].replace("inventory.yml", "generator.yml"), seed=999, outputs_override=[])
    assert [(h.name, h.ip, h.mac) for h in app.inv.hosts] == [(h.name, h.ip, h.mac) for h in other.inv.hosts]
    assert [u.sid for u in app.inv.users] == [u.sid for u in other.inv.users]


@pytest.fixture()
def fast_sleep(monkeypatch):
    real = asyncio.sleep

    async def short(d, *a, **k):
        return await real(0)
    monkeypatch.setattr(asyncio, "sleep", short)


def test_phishing_story_is_consistent_across_sources(app, fast_sleep, tmp_path):
    events = []
    app.runner.emit = events.append
    app.runner.pcap_dir = tmp_path
    rec = asyncio.run(app.runner.run(app.scenarios["phishing_macro_c2"]))
    victim_ip = rec["entities"]["victim"]["ip"]
    victim = rec["entities"]["victim"]["name"]
    domain = rec["entities"]["mal_domain"]
    by_src = {}
    for e in events:
        by_src.setdefault(e.source, []).append(e.body)
    assert {"squid", "fortigate", "windows_sysmon", "windows_security", "windows_powershell"} <= set(by_src)
    assert all(victim_ip in b for b in by_src["squid"])
    assert all(f"srcip={victim_ip} " in b for b in by_src["fortigate"])
    assert all(victim in b for b in by_src["windows_sysmon"])
    assert any(domain in b for b in by_src["windows_sysmon"])
    assert list((tmp_path / "queue").glob("*.pcap")), "IDS pcap not queued"
