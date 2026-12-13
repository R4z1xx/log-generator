"""Scenario engine: YAML-defined attack stories spanning several log sources.

Step types (executed in order):
  - {source, template, vars, count, every}   render a template (count times, `every` seconds apart)
  - {sleep: 5} / {sleep: {min: 2, max: 8}}  wait
  - {set: {name: expr}}                    bind more entities mid-scenario
  - {replay: dataset, pins: {...}}         replay a real attack dataset, entity-rewritten
  - {pcap: [flows...]}                     queue a PCAP for the IDS replayer (dns/http/tls/smb/syn_scan)
  - {parallel: [steps...]}                 run sub-steps concurrently
Every step accepts `when: "{{ expr }}"` and `probability: 0.5`.

Scenario keys besides steps: `hours` (when the scheduler favours it: office, after_hours or any), `verdict`
(malicious, or benign for legitimate activity that looks like an attack) and `twin_of` (the attack a
benign scenario resembles). Verdict and twin go to the ground truth.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import ConfigError, load_yaml
from .events import Event
from .inventory import Host, User
from .pcapgen import build_from_spec
from .render import Renderer
from .replay import Replayer

log = logging.getLogger("loggen.scenarios")

STEP_KEYS = {"source", "template", "vars", "count", "every", "sleep", "set", "replay", "pins", "pcap",
             "parallel", "when", "probability", "name", "max_gap", "speed"}


@dataclass
class Scenario:
    name: str
    description: str
    steps: list[dict]
    entities: dict[str, Any] = field(default_factory=dict)
    mitre: list[str] = field(default_factory=list)
    weight: float = 1.0
    severity: str = "medium"
    enabled: bool = True
    hours: str = "any"
    verdict: str = "malicious"
    twin_of: str | None = None

    def datasets(self) -> set[str]:
        return {s["replay"] for _, s in iter_steps(self.steps) if "replay" in s}


HOURS = ("any", "office", "after_hours")
VERDICTS = ("malicious", "benign")


def window_factor(hours: str, now: datetime) -> float:
    """How likely a scenario is to be picked at local time `now`. office: user-driven activity (a phishing
    click, an MFA prompt, IT work) in working hours; after_hours: hands-on intrusions, which favour evenings and
    weekends when IT is away; any: Internet noise, around the clock."""
    if hours == "any":
        return 1.0
    h = now.hour + now.minute / 60
    weekday = now.weekday() < 5
    work = weekday and 8 <= h < 18
    shoulder = weekday and (7 <= h < 8 or 18 <= h < 20)
    if hours == "office":
        return 1.0 if work else 0.3 if shoulder else 0.02
    return 0.2 if work else 0.6 if shoulder else 1.0


def iter_steps(steps: list, where: str = ""):
    """(location, step) for every step, parallel sub-steps right after their parent."""
    for i, s in enumerate(steps):
        loc = f"{where}.steps[{i}]"
        yield loc, s
        if isinstance(s, dict) and "parallel" in s:
            yield from iter_steps(s["parallel"], f"{loc}.parallel")


def load_scenarios(directory: str | Path) -> dict[str, Scenario]:
    d = Path(directory)
    if not d.is_dir():
        return {}
    out: dict[str, Scenario] = {}
    for f in sorted(list(d.glob("*.yml")) + list(d.glob("*.yaml"))):
        raw = load_yaml(f, interpolate=False) or {}
        docs = raw if isinstance(raw, list) else [raw]
        for s in docs:
            name = s.get("name") or f.stem
            if name in out:
                raise ConfigError(f"duplicate scenario name {name} ({f})")
            if not isinstance(s.get("steps"), list) or not s["steps"]:
                raise ConfigError(f"scenario {name} ({f}): steps must be a non-empty list")
            hours, verdict = s.get("hours", "any"), s.get("verdict", "malicious")
            if hours not in HOURS:
                raise ConfigError(f"scenario {name} ({f}): hours must be one of {', '.join(HOURS)}")
            if verdict not in VERDICTS:
                raise ConfigError(f"scenario {name} ({f}): verdict must be one of {', '.join(VERDICTS)}")
            out[name] = Scenario(
                name=name, description=s.get("description", ""), steps=s["steps"],
                entities=s.get("entities") or {}, mitre=list(s.get("mitre") or []),
                weight=float(s.get("weight", 1.0)), severity=s.get("severity", "medium"),
                enabled=bool(s.get("enabled", True)), hours=hours, verdict=verdict, twin_of=s.get("twin_of"),
            )
    for sc in out.values():
        if sc.twin_of and sc.twin_of not in out:
            raise ConfigError(f"scenario {sc.name}: twin_of {sc.twin_of!r} is not a scenario")
    return out


def validate_scenario(sc: Scenario, renderer: Renderer, datasets: set[str]) -> list[str]:
    errs: list[str] = []
    for loc, s in iter_steps(sc.steps):
        loc = sc.name + loc
        if not isinstance(s, dict):
            errs.append(f"{loc}: step must be a mapping")
            continue
        unknown = set(s) - STEP_KEYS
        if unknown:
            errs.append(f"{loc}: unknown keys {sorted(unknown)}")
        if "source" in s:
            spec = renderer.sources.get(s["source"])
            if spec is None:
                errs.append(f"{loc}: unknown source {s['source']}")
            elif not (spec.dir / f"{s.get('template')}.j2").is_file():
                errs.append(f"{loc}: template {s['source']}/{s.get('template')}.j2 not found")
        elif "replay" in s:
            if s["replay"] not in datasets:
                errs.append(f"{loc}: unknown dataset {s['replay']}")
        elif "parallel" not in s and not ({"sleep", "set", "pcap"} & set(s)):
            errs.append(f"{loc}: step has no action (source/replay/pcap/sleep/set/parallel)")
    return errs


def dry_run(sc: Scenario, renderer: Renderer) -> list[str]:
    """Evaluate entities and render every template step once (no sleeps, replays or pcaps)."""
    errs: list[str] = []
    ctx: dict[str, Any] = {}
    try:
        for k, expr in sc.entities.items():
            ctx[k] = renderer.evaluate(expr, ctx)
    except Exception as e:  # noqa: BLE001
        return [f"{sc.name}: entities: {type(e).__name__}: {e}"]

    for loc, s in iter_steps(sc.steps):
        try:
            if "set" in s:
                for k, expr in s["set"].items():
                    ctx[k] = renderer.evaluate(expr, ctx)
            if "source" in s:
                local = {**ctx, "i": 0, "count": 1}
                vars_ = renderer.evaluate(s.get("vars") or {}, local)
                renderer.render(s["source"], s["template"], {**local, **vars_})
            if "pcap" in s:
                flows = renderer.evaluate(s["pcap"], ctx)
                build_from_spec(flows if isinstance(flows, list) else [flows], renderer.rng)
            if "pins" in s:
                renderer.evaluate(s["pins"], ctx)
        except Exception as e:  # noqa: BLE001
            errs.append(f"{sc.name}{loc}: {type(e).__name__}: {e}")
    return errs


def _span(v: Any, rng, default: float = 0.0) -> float:
    if v is None:
        return default
    if isinstance(v, dict):
        return rng.uniform(float(v.get("min", 0)), float(v.get("max", v.get("min", 0))))
    return float(v)


def _plain(v: Any) -> Any:
    if isinstance(v, Host):
        return {"name": v.name, "ip": v.ip, "role": v.role}
    if isinstance(v, User):
        return {"user": v.sam, "email": v.email}
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, dict):
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return str(v)


class ScenarioRunner:
    def __init__(self, renderer: Renderer, emit: Callable[[Event], None], replayer: Replayer | None,
                 pcap_dir: str | None, pcap_enabled: bool, truth_path: str | None = None):
        self.r = renderer
        self.emit = emit
        self.replayer = replayer
        self.pcap_dir = Path(pcap_dir) if pcap_dir else None
        self.pcap_enabled = pcap_enabled
        self.truth_path = Path(truth_path) if truth_path else None
        self.runs = 0
        self.max_pcap_queue = 200
        self._queue_warned = False

    def _truth(self, record: dict) -> None:
        if not self.truth_path:
            return
        try:
            self.truth_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.truth_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, default=str) + "\n")
        except OSError as e:
            log.warning("cannot write ground truth: %s", e)

    async def run(self, sc: Scenario, overrides: dict[str, Any] | None = None) -> dict:
        run_id = uuid.uuid4().hex[:12]
        rng = self.r.rng
        ctx: dict[str, Any] = {}
        for k, expr in sc.entities.items():
            ctx[k] = self.r.evaluate(expr, ctx)
        for k, v in (overrides or {}).items():
            ctx[k] = self.r.evaluate(v, ctx) if isinstance(v, str) else v
        started = datetime.now(timezone.utc)
        meta = {"scenario": sc.name, "run_id": run_id}
        log.info("scenario %s [%s] started: %s", sc.name, run_id,
                 ", ".join(f"{k}={v}" for k, v in ctx.items() if isinstance(v, (str, Host, User, int))))
        counts = {"events": 0}
        await self._steps(sc.steps, ctx, meta, rng, counts)
        self.runs += 1
        ended = datetime.now(timezone.utc)
        record = {"run_id": run_id, "scenario": sc.name, "verdict": sc.verdict, "description": sc.description,
                  "mitre": sc.mitre, "severity": sc.severity, "start": started.isoformat(), "end": ended.isoformat(),
                  "events": counts["events"], "entities": _plain(ctx)}
        if sc.twin_of:
            record["twin_of"] = sc.twin_of
        self._truth(record)
        log.info("scenario %s [%s] finished: %d events in %.1fs", sc.name, run_id, counts["events"],
                 (ended - started).total_seconds())
        return record

    async def _steps(self, steps: list[dict], ctx: dict, meta: dict, rng, counts: dict) -> None:
        for step in steps:
            if "probability" in step and rng.random() >= float(step["probability"]):
                continue
            if "when" in step and not self.r.evaluate(step["when"], ctx):
                continue
            await self._step(step, ctx, meta, rng, counts)

    async def _step(self, step: dict, ctx: dict, meta: dict, rng, counts: dict) -> None:
        if "set" in step:
            for k, expr in step["set"].items():
                ctx[k] = self.r.evaluate(expr, ctx)
        if "sleep" in step:
            await asyncio.sleep(_span(step["sleep"], rng))
        if "parallel" in step:
            await asyncio.gather(*(self._steps([s], dict(ctx), meta, rng, counts) for s in step["parallel"]))
        if "source" in step:
            count = step.get("count", 1)
            count = int(self.r.evaluate(count, ctx)) if isinstance(count, str) else int(round(_span(count, rng, 1)))
            for i in range(max(count, 0)):
                local = {**ctx, "i": i, "count": count}
                vars_ = self.r.evaluate(step.get("vars") or {}, local)
                for ev in self.r.render(step["source"], step["template"], {**local, **vars_}):
                    self.emit(ev)
                    counts["events"] += 1
                if i < count - 1:
                    await asyncio.sleep(_span(step.get("every"), rng, 0.0))
        if "replay" in step:
            if not self.replayer:
                log.warning("scenario %s: replay disabled, skipping %s", meta["scenario"], step["replay"])
            elif not self.replayer.available(step["replay"]):
                log.warning("scenario %s: dataset %s not fetched, skipping (run: loggen fetch)",
                            meta["scenario"], step["replay"])
            else:
                pins = self.r.evaluate(step.get("pins") or {}, ctx)
                kw = {k: float(step[k]) for k in ("max_gap", "speed") if k in step}
                n = await self.replayer.play(step["replay"], self.emit, pins=pins, tz=self.r.tz, **kw)
                counts["events"] += n
        if "pcap" in step:
            if not (self.pcap_enabled and self.pcap_dir):
                return
            queue = self.pcap_dir / "queue"
            backlog = len(list(queue.glob("*.pcap"))) if queue.is_dir() else 0
            if backlog >= self.max_pcap_queue:
                if not self._queue_warned:
                    log.warning("pcap queue holds %d files - is the ids profile running? skipping pcap steps",
                                backlog)
                    self._queue_warned = True
                return
            self._queue_warned = False
            flows = self.r.evaluate(step["pcap"], ctx)
            fb = build_from_spec(flows if isinstance(flows, list) else [flows], rng)
            path = self.pcap_dir / "queue" / f"{int(time.time() * 1000)}-{meta['scenario']}-{meta['run_id']}.pcap"
            await asyncio.to_thread(fb.write, path)
            log.info("scenario %s: queued %s (%d packets) for IDS replay", meta["scenario"], path.name, len(fb.packets))


def select(scenarios: dict[str, Scenario], include: list[str], exclude: list[str]) -> list[Scenario]:
    return [s for n, s in scenarios.items()
            if s.enabled and any(fnmatch.fnmatch(n, p) for p in include or ["*"])
            and not any(fnmatch.fnmatch(n, p) for p in exclude or [])]
