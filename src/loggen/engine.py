"""Wires everything together and runs the long-lived generator."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import signal
import time
from datetime import datetime
from pathlib import Path

from faker import Faker

from .config import load_config
from .inventory import load_inventory
from .outputs import Dispatcher, FileOutput, build_outputs
from .pcapgen import benign_pcap
from .render import Renderer
from .replay import Replayer, fetch, load_datasets
from .scenarios import ScenarioRunner, dry_run, load_scenarios, select, validate_scenario

log = logging.getLogger("loggen")


def diurnal_factor(now: datetime) -> float:
    """Office-hours activity curve (local time): busy 08-18 on weekdays, quiet nights/weekends."""
    h = now.hour + now.minute / 60
    if now.weekday() >= 5:
        return 0.15
    if 8 <= h < 18:
        return 1.0 if not 12 <= h < 13.5 else 0.6
    if 7 <= h < 8 or 18 <= h < 20:
        return 0.45
    return 0.12


class App:
    def __init__(self, config_path: str, seed: int | None = None, outputs_override: list[dict] | None = None):
        self.cfg = load_config(config_path)
        if seed is not None:
            self.cfg["seed"] = seed
        s = self.cfg.get("seed")
        s = int(s) if s not in (None, "") else None
        self.cfg["seed"] = s
        self.rng = random.Random(s)
        if s is not None:
            Faker.seed(s)
        self.inv = load_inventory(self.cfg["paths"]["inventory"], self.cfg["paths"].get("state"))
        self.renderer = Renderer(self.cfg, self.inv, self.rng)
        self.datasets = load_datasets(self.cfg["paths"]["datasets"])
        self.scenarios = load_scenarios(self.cfg["paths"]["scenarios"])
        out_cfg = outputs_override if outputs_override is not None else self.cfg["outputs"]
        self.outputs = build_outputs(out_cfg, self._source_default)
        self.dispatcher = Dispatcher(self.outputs)
        self.emit = self.dispatcher.emit
        self.replayer = (Replayer(self.cfg, self.inv, self.datasets, self.cfg["windows"]["format"],
                                  set(self.renderer.sources))
                         if self.cfg["replay"]["enabled"] else None)
        pcap_cfg = self.cfg["pcap"]
        self.runner = ScenarioRunner(self.renderer, self.emit, self.replayer, self.cfg["paths"]["pcap"],
                                     bool(pcap_cfg.get("enabled")), self.cfg["paths"].get("truth"))
        self._active: set[asyncio.Task] = set()
        self._crashed = False

    @contextlib.asynccontextmanager
    async def oneshot(self):
        """Run the outputs for a one-shot command and flush them on exit. One-shots share files with
        the running generator, so they never rotate."""
        for o in self.outputs:
            if isinstance(o, FileOutput):
                o.max_bytes = 0
        tasks = [asyncio.create_task(o.run()) for o in self.outputs]
        try:
            yield
        finally:
            await self.dispatcher.drain(timeout=10)
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def _source_default(self, source: str, output_kind: str) -> str:
        spec = self.renderer.sources.get(source)
        return spec.default_format(output_kind) if spec else "rfc3164"

    # ----------------------------------------------------------------- validation
    def validate(self) -> list[str]:
        errs: list[str] = []
        for name, spec in self.renderer.sources.items():
            for t in sorted(p.stem for p in spec.dir.glob("*.j2")):
                try:
                    evs = self.renderer.render(name, t)
                    if not evs:
                        errs.append(f"{name}/{t}: rendered no events")
                except Exception as e:  # noqa: BLE001 - report every broken template
                    errs.append(f"{name}/{t}: {type(e).__name__}: {e}")
        for sc in self.scenarios.values():
            static = validate_scenario(sc, self.renderer, set(self.datasets))
            errs.extend(static or dry_run(sc, self.renderer))
        return errs

    # ----------------------------------------------------------------- loops
    async def _baseline(self, name: str) -> None:
        spec = self.renderer.sources[name]
        names = list(spec.weights)
        weights = [spec.weights[n] for n in names]
        mult = float(self.cfg["baseline"].get("rate_multiplier", 1.0))
        diurnal = bool(self.cfg["baseline"].get("diurnal", True)) and spec.diurnal
        while True:
            rate = spec.rate * mult * (diurnal_factor(self.renderer.now()) if diurnal else 1.0)
            await asyncio.sleep(self.rng.expovariate(rate) if rate > 0 else 60)
            if rate <= 0:
                continue
            t = self.rng.choices(names, weights=weights, k=1)[0]
            try:
                for ev in self.renderer.render(name, t):
                    self.emit(ev)
            except Exception:  # noqa: BLE001 - a broken template must not kill the generator
                log.exception("baseline %s/%s failed", name, t)
                await asyncio.sleep(5)

    async def _scenarios(self) -> None:
        sc_cfg = self.cfg["scenarios"]
        pool = select(self.scenarios, sc_cfg.get("include"), sc_cfg.get("exclude"))
        if not pool:
            log.warning("no scenarios enabled")
            return
        log.info("scenarios enabled: %s", ", ".join(s.name for s in pool))
        await asyncio.sleep(float(sc_cfg.get("start_delay", 30)))
        iv = sc_cfg.get("interval") or {}
        max_conc = int(sc_cfg.get("max_concurrent", 3))
        while True:
            self._active = {t for t in self._active if not t.done()}
            if len(self._active) < max_conc:
                sc = self.rng.choices(pool, weights=[s.weight for s in pool], k=1)[0]
                task = asyncio.create_task(self._run_safe(sc), name=f"scenario:{sc.name}")
                self._active.add(task)
            await asyncio.sleep(self.rng.uniform(float(iv.get("min", 300)), float(iv.get("max", 900))))

    async def _run_safe(self, sc, overrides=None):
        try:
            return await self.runner.run(sc, overrides)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            log.exception("scenario %s failed", sc.name)

    async def _pcap_baseline(self) -> None:
        pc = self.cfg["pcap"]
        d = Path(self.cfg["paths"]["pcap"]) / "baseline"
        n = int(pc.get("baseline_files", 10))
        i = 0
        while True:
            fb = benign_pcap(self.inv, self.renderer.helpers, self.rng, flows=int(pc.get("baseline_flows", 25)))
            await asyncio.to_thread(fb.write, d / f"baseline-{i % n:03d}.pcap")
            i += 1
            await asyncio.sleep(float(pc.get("baseline_interval", 60)))

    async def _stats(self) -> None:
        interval = float(self.cfg.get("stats_interval", 60))
        last: dict[str, int] = {}
        while True:
            await asyncio.sleep(interval)
            counts = dict(self.dispatcher.counts)
            rates = {k: round((v - last.get(k, 0)) / interval, 2) for k, v in counts.items()}
            last = counts
            outs = {o.name: o.stats() for o in self.outputs}
            log.info("stats eps=%s outputs=%s scenario_runs=%d", rates, outs, self.runner.runs)

    async def _heartbeat(self) -> None:
        p = Path(self.cfg["paths"]["heartbeat"])
        while True:
            try:
                p.write_text(str(int(time.time())))
            except OSError:
                pass
            await asyncio.sleep(10)

    async def fetch_datasets(self, names: list[str] | None = None, force: bool = False) -> dict[str, str]:
        result: dict[str, str] = {}
        for name, ds in self.datasets.items():
            if names and name not in names:
                continue
            try:
                await asyncio.to_thread(fetch, ds, self.cfg["paths"]["cache"], force)
                result[name] = "ok"
            except Exception as e:  # noqa: BLE001
                result[name] = f"failed: {e}"
                log.warning("dataset %s: fetch failed: %s", name, e)
        return result

    # ----------------------------------------------------------------- main
    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        stop = asyncio.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:  # pragma: no cover
                pass

        log.info("inventory: %s", self.inv.summary())
        tasks = [asyncio.create_task(o.run(), name=f"output:{o.name}") for o in self.outputs]
        tasks += [asyncio.create_task(self._heartbeat(), name="heartbeat"),
                  asyncio.create_task(self._stats(), name="stats")]
        if self.replayer and self.cfg["replay"].get("fetch_on_start", True) and self.cfg["scenarios"]["enabled"]:
            wanted = sorted({d for s in select(self.scenarios, self.cfg["scenarios"].get("include"),
                                               self.cfg["scenarios"].get("exclude")) for d in s.datasets()})
            tasks.append(asyncio.create_task(self.fetch_datasets(wanted), name="fetch"))
        if self.cfg["baseline"].get("enabled", True):
            for name, spec in self.renderer.sources.items():
                if spec.enabled and spec.weights and spec.rate > 0:
                    tasks.append(asyncio.create_task(self._baseline(name), name=f"baseline:{name}"))
        if self.cfg["scenarios"].get("enabled", True):
            tasks.append(asyncio.create_task(self._scenarios(), name="scenarios"))
        if self.cfg["pcap"].get("enabled"):
            tasks.append(asyncio.create_task(self._pcap_baseline(), name="pcap"))
        log.info("generator running: %d sources, %d scenarios, %d datasets, outputs=%s",
                 len(self.renderer.sources), len(self.scenarios), len(self.datasets),
                 [f"{o.kind}:{o.name}" for o in self.outputs])

        def _done(t: asyncio.Task) -> None:
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                log.error("task %s crashed: %r", t.get_name(), exc, exc_info=exc)
                stop.set()  # crash -> exit non-zero, let the orchestrator restart us
                self._crashed = True
            elif t.get_name() != "fetch":
                log.error("task %s exited unexpectedly", t.get_name())
                stop.set()
                self._crashed = True

        for t in tasks:
            t.add_done_callback(_done)
        await stop.wait()
        log.info("shutting down")
        for t in [*tasks, *self._active]:
            if not t.get_name().startswith("output:"):
                t.cancel()
        await self.dispatcher.drain(timeout=5)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, *self._active, return_exceptions=True)
        if self._crashed:
            raise SystemExit(1)

    async def run_one(self, scenario: str, overrides: dict | None = None) -> dict | None:
        """Run a single scenario now, then flush and return (CLI / automation testing)."""
        sc = self.scenarios.get(scenario)
        if sc is None:
            raise KeyError(f"unknown scenario {scenario!r}; available: {', '.join(sorted(self.scenarios))}")
        async with self.oneshot():
            if self.replayer:
                missing = [d for d in sc.datasets() if not self.replayer.available(d)]
                if missing:
                    await self.fetch_datasets(missing)
            return await self.runner.run(sc, overrides)
