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
    assert {"fortigate", "windows_sysmon", "windows_security", "windows_powershell"} <= set(by_src)
    assert all(f"srcip={victim_ip} " in b for b in by_src["fortigate"])
    assert all(victim in b for b in by_src["windows_sysmon"])
    assert any(domain in b for b in by_src["windows_sysmon"])
    assert list((tmp_path / "queue").glob("*.pcap")), "IDS pcap not queued"


def test_scheduler_follows_each_scenario_time_window(app):
    from datetime import datetime
    from zoneinfo import ZoneInfo
    from loggen.scenarios import HOURS, window_factor
    tz = ZoneInfo("Europe/Paris")
    tuesday_10h, tuesday_3h, sunday_15h = (datetime(2026, 12, 8, 10, tzinfo=tz), datetime(2026, 12, 8, 3, tzinfo=tz),
                                           datetime(2026, 12, 13, 15, tzinfo=tz))
    assert window_factor("office", tuesday_10h) == 1.0
    assert window_factor("office", tuesday_3h) < 0.05 and window_factor("office", sunday_15h) < 0.05
    assert window_factor("after_hours", tuesday_3h) == window_factor("after_hours", sunday_15h) == 1.0
    assert window_factor("after_hours", tuesday_10h) < 0.5
    assert all(window_factor("any", t) == 1.0 for t in (tuesday_10h, tuesday_3h, sunday_15h))
    assert {sc.hours for sc in app.scenarios.values()} == set(HOURS)
    # a user has to open the phishing mail; an intruder with stolen credentials prefers the night
    assert app.scenarios["phishing_macro_c2"].hours == "office" and app.scenarios["dcsync"].hours == "after_hours"


def test_scenario_keys_are_checked(tmp_path):
    from loggen.config import ConfigError
    from loggen.scenarios import load_scenarios
    step = "steps: [{sleep: 1}]\n"
    for body, msg in (("hours: off\n", "hours"), ("verdict: fine\n", "verdict"), ("twin_of: nope\n", "twin_of")):
        (tmp_path / "a.yml").write_text("name: a\n" + body + step)
        with pytest.raises(ConfigError, match=msg):
            load_scenarios(tmp_path)


def test_benign_twins_are_marked_in_the_ground_truth(app, fast_sleep, tmp_path):
    import json
    benign = [sc for sc in app.scenarios.values() if sc.verdict == "benign"]
    assert len(benign) >= 5
    for sc in benign:
        assert not sc.twin_of or app.scenarios[sc.twin_of].verdict == "malicious"
    app.runner.emit = lambda ev: None
    app.runner.truth_path = tmp_path / "truth.jsonl"
    asyncio.run(app.runner.run(app.scenarios["entra_connect_sync"]))
    asyncio.run(app.runner.run(app.scenarios["dcsync"]))
    recs = [json.loads(line) for line in app.runner.truth_path.read_text().splitlines()]
    assert [(r["scenario"], r["verdict"], r.get("twin_of")) for r in recs] == [
        ("entra_connect_sync", "benign", "dcsync"), ("dcsync", "malicious", None)]
