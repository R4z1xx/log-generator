"""Command line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path

from . import __version__
from .config import ConfigError

DEFAULT_CONFIG = os.environ.get("LOGGEN_CONFIG", "/app/config/generator.yml")


def _setup_logging(level: str) -> None:
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")


def _app(args, outputs_override=None):
    from .engine import App
    return App(args.config, seed=args.seed, outputs_override=outputs_override)


def _parse_kv(items: list[str]) -> dict:
    out = {}
    for it in items or []:
        if "=" not in it:
            raise SystemExit(f"--set expects key=value, got {it!r}")
        k, v = it.split("=", 1)
        out[k] = v
    return out


def cmd_run(args) -> int:
    app = _app(args)
    asyncio.run(app.run())
    return 0


def cmd_validate(args) -> int:
    app = _app(args, outputs_override=[])
    errs = app.validate()
    for e in errs:
        print(f"ERROR {e}")
    n_t = sum(len(s.weights) for s in app.renderer.sources.values())
    print(f"{'FAILED' if errs else 'OK'}: {len(app.renderer.sources)} sources, {n_t} baseline templates, "
          f"{len(app.scenarios)} scenarios, {len(app.datasets)} datasets, {len(app.inv.users)} users, "
          f"{len(app.inv.hosts)} hosts")
    return 1 if errs else 0


def cmd_list(args) -> int:
    app = _app(args, outputs_override=[])
    print("SOURCES")
    for n, s in app.renderer.sources.items():
        print(f"  {n:<20} rate={s.rate:<5} syslog={s.syslog_format:<8} file={s.file_format:<5} "
              f"templates={','.join(s.weights) or '-'}")
    print("\nSCENARIOS")
    for n, s in app.scenarios.items():
        flag = "" if s.enabled else " (disabled)"
        kind = "benign" if s.verdict == "benign" else ""
        print(f"  {n:<32} {s.hours:<11} {kind:<6} {','.join(s.mitre):<28} {s.description}{flag}")
    print("\nDATASETS")
    for n, d in app.datasets.items():
        ok = app.replayer.available(n) if app.replayer else False
        print(f"  {n:<32} {'fetched' if ok else 'missing':<8} {','.join(d.mitre):<12} {d.description}")
    return 0


def cmd_sample(args) -> int:
    app = _app(args, outputs_override=[])
    spec = app.renderer.sources.get(args.source)
    if not spec:
        print(f"unknown source {args.source}; have: {', '.join(app.renderer.sources)}", file=sys.stderr)
        return 2
    fmt = args.format or spec.file_format
    from .events import FORMATTERS
    for _ in range(args.count):
        t = args.template or app.rng.choices(list(spec.weights), weights=list(spec.weights.values()))[0]
        for ev in app.renderer.render(args.source, t, _parse_kv(args.set)):
            print(FORMATTERS[fmt](ev))
    return 0


def cmd_samples(args) -> int:
    """Write example logs of every source, one folder per source, as they land on disk / on the wire."""
    from datetime import datetime, timedelta

    from .events import FORMATTERS
    app = _app(args, outputs_override=[])
    r = app.renderer
    out = Path(args.out)
    paths = next((o.get("paths") or {} for o in app.cfg["outputs"] if o.get("type") == "file"), {})
    start = datetime.fromisoformat(args.start).replace(tzinfo=r.tz)
    written = []
    for name, spec in sorted(r.sources.items()):
        templates = sorted(p.stem for p in spec.dir.glob("*.j2"))
        if not templates:
            continue
        variants = [("", r.windows_format)] + ([(".json", "json")] if spec.windows and r.windows_format != "json" else [])
        for suffix, wfmt in variants:
            r.windows_format = wfmt
            t, events = start, []
            for _ in range(args.count):  # every event type, interleaved, a few seconds to a minute apart
                for tpl in templates:
                    events += r.render(name, tpl, now=t)
                    t += timedelta(seconds=app.rng.uniform(3, 60))
            fname = Path(paths.get(name, f"{name}.log")).name
            if suffix:
                fname = fname.replace(".xml", "").replace(".log", "") + ".json.log"
            d = out / name
            d.mkdir(parents=True, exist_ok=True)
            lines = [FORMATTERS[spec.file_format](e) for e in events]
            (d / fname).write_text("\n".join(lines) + "\n")
            written.append(d / fname)
            if suffix:
                continue
            if spec.syslog_format != spec.file_format:  # what a syslog receiver gets
                sl = [FORMATTERS[spec.syslog_format](e) for e in events[: args.syslog_lines]]
                (d / "syslog.log").write_text("\n".join(sl) + "\n")
                written.append(d / "syslog.log")
            if lines and lines[0].lstrip().startswith("{"):  # readable copy: one record per event type
                seen, recs = set(), []
                for line in lines:
                    rec = json.loads(line)
                    key = rec.get("operationName") or rec.get("eventName") or rec.get("Operation") or \
                        (rec.get("protoPayload") or {}).get("methodName") or line[:40]
                    if key not in seen:
                        seen.add(key)
                        recs.append(rec)
                (d / "examples.pretty.json").write_text(json.dumps(recs, indent=2, ensure_ascii=False) + "\n")
                written.append(d / "examples.pretty.json")
        r.windows_format = variants[0][1]
    for f in written:
        print(f)
    return 0


def cmd_scenario(args) -> int:
    outs = [{"type": "stdout", "name": "stdout"}] if args.stdout else None
    app = _app(args, outputs_override=outs)
    if args.fast:
        app.cfg["replay"]["max_gap"] = 0.2
        _no_sleep()
    try:
        rec = asyncio.run(app.run_one(args.name, _parse_kv(args.set)))
    except KeyError as e:
        print(e.args[0], file=sys.stderr)
        return 2
    print(json.dumps(rec, indent=2, default=str), file=sys.stderr)
    return 0


def _no_sleep() -> None:
    """--fast: collapse every scenario delay so a full story is emitted in seconds."""
    real = asyncio.sleep

    async def short(delay, *a, **k):
        return await real(min(delay, 0.05), *a, **k)
    asyncio.sleep = short  # type: ignore[assignment]


def cmd_replay(args) -> int:
    outs = [{"type": "stdout", "name": "stdout"}] if args.stdout else None
    app = _app(args, outputs_override=outs)
    if not app.replayer:
        print("replay is disabled in config", file=sys.stderr)
        return 2
    victim = app.inv.host(args.victim) if args.victim else None
    if args.victim and not victim:
        print(f"unknown host {args.victim}", file=sys.stderr)
        return 2

    async def go():
        async with app.oneshot():
            if not app.replayer.available(args.name):
                await app.fetch_datasets([args.name])
            return await app.replayer.play(args.name, app.emit, pins={"victim": victim} if victim else None,
                                           tz=app.renderer.tz, max_gap=args.max_gap)
    n = asyncio.run(go())
    print(f"replayed {n} events from {args.name}", file=sys.stderr)
    return 0


def cmd_fetch(args) -> int:
    app = _app(args, outputs_override=[])
    res = asyncio.run(app.fetch_datasets(args.names or None, force=args.force))
    for k, v in res.items():
        print(f"{k:<36} {v}")
    return 0 if all(v == "ok" for v in res.values()) else 1


def cmd_sink(args) -> int:
    from .sink import serve
    try:
        asyncio.run(serve(args.listen, args.dir))
    except KeyboardInterrupt:
        pass
    return 0


def cmd_health(args) -> int:
    p = Path(args.heartbeat)
    try:
        age = time.time() - float(p.read_text().strip())
    except (OSError, ValueError):
        return 1
    return 0 if age < args.max_age else 1


def cmd_identity(args) -> int:
    from . import identity
    from .config import load_config, load_yaml
    cfg = load_config(args.config)
    company = (load_yaml(cfg["paths"]["inventory"]) or {}).get("company") or {}
    state = cfg["paths"].get("state")
    is_random = str(company.get("name") or "random").lower() in ("random", "auto", "")
    if args.new:
        if not is_random:
            print(f"company.name is fixed to {company.get('name')!r} in the inventory; set it to 'random' "
                  "(or unset LOGGEN_COMPANY) to use generated identities", file=sys.stderr)
            return 2
        identity.load_or_create(state, force_new=True)
        print("new identity saved; restart the generator to use it (docker compose restart generator)",
              file=sys.stderr)
    ident = identity.resolve(company, state)
    src = f"random, persisted in {state}/identity.json" if is_random else "fixed in inventory"
    print(f"{ident['name']}  ({src})")
    for k in ("code", "domain", "netbios", "email_domain", "public_domain"):
        print(f"  {k:<14} {ident[k]}")
    return 0


def cmd_inventory(args) -> int:
    app = _app(args, outputs_override=[])
    inv = app.inv
    print(f"{inv.company} [{inv.code}] - AD domain {inv.domain} ({inv.netbios_domain}) - {inv.domain_sid} - "
          f"mail {inv.email_domain}")
    print(f"\n{'HOST':<20} {'IP':<15} {'ROLE':<18} {'OS':<15} OWNER")
    for h in inv.hosts:
        print(f"{h.name:<20} {h.ip:<15} {h.role:<18} {h.os:<15} {h.owner or ''}")
    print(f"\n{'USER':<16} {'NAME':<24} {'DEPT':<12} {'ADMIN':<6} WORKSTATION")
    for u in inv.users:
        print(f"{u.sam:<16} {u.display:<24} {u.department:<12} {str(u.admin):<6} "
              f"{u.workstation.name if u.workstation else '-'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="loggen", description="Synthetic enterprise log generator")
    p.add_argument("-c", "--config", default=DEFAULT_CONFIG, help=f"generator.yml (default {DEFAULT_CONFIG})")
    p.add_argument("--seed", type=int, default=None, help="random seed for reproducible runs")
    p.add_argument("--log-level", default=os.environ.get("LOGGEN_LOG_LEVEL", "INFO"))
    p.add_argument("-V", "--version", action="version", version=f"loggen {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("run", help="run the continuous generator").set_defaults(fn=cmd_run)
    sub.add_parser("validate", help="load config and render every template once").set_defaults(fn=cmd_validate)
    sub.add_parser("list", help="list sources, scenarios and datasets").set_defaults(fn=cmd_list)
    sub.add_parser("inventory", help="print the fake company inventory").set_defaults(fn=cmd_inventory)

    s = sub.add_parser("identity", help="show the company identity of this instance")
    s.add_argument("--new", action="store_true", help="discard it and generate a new random company")
    s.set_defaults(fn=cmd_identity)

    s = sub.add_parser("sample", help="print baseline events of one source to stdout")
    s.add_argument("source")
    s.add_argument("-t", "--template")
    s.add_argument("-n", "--count", type=int, default=5)
    s.add_argument("-f", "--format", choices=["rfc3164", "rfc5424", "raw", "line", "line_iso", "body"])
    s.add_argument("--set", action="append", help="template variable key=value")
    s.set_defaults(fn=cmd_sample)

    s = sub.add_parser("samples", help="write example logs of every source into a folder")
    s.add_argument("--out", default="samples")
    s.add_argument("-n", "--count", type=int, default=3, help="events per template")
    s.add_argument("--start", default="2026-03-10T09:30:00", help="local time of the first event")
    s.add_argument("--syslog-lines", type=int, default=12)
    s.set_defaults(fn=cmd_samples)

    s = sub.add_parser("scenario", help="run one scenario now through the configured outputs")
    s.add_argument("name")
    s.add_argument("--set", action="append", help="override an entity, e.g. --set \"victim={{ pick_host('workstation') }}\"")
    s.add_argument("--stdout", action="store_true", help="print to stdout instead of configured outputs")
    s.add_argument("--fast", action="store_true", help="skip delays between steps")
    s.set_defaults(fn=cmd_scenario)

    s = sub.add_parser("replay", help="replay one dataset now")
    s.add_argument("name")
    s.add_argument("--victim", help="inventory host to pin the dataset's main host to")
    s.add_argument("--max-gap", type=float, default=None)
    s.add_argument("--stdout", action="store_true")
    s.set_defaults(fn=cmd_replay)

    s = sub.add_parser("fetch", help="download attack datasets into the cache")
    s.add_argument("names", nargs="*")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_fetch)

    s = sub.add_parser("sink", help="receive syslog and write it to files (local testing)")
    s.add_argument("--listen", action="append", required=True, help="tcp:PORT or udp:PORT (repeatable)")
    s.add_argument("--dir", default="/sink")
    s.set_defaults(fn=cmd_sink)

    s = sub.add_parser("health", help="exit 0 if the generator heartbeat is fresh")
    s.add_argument("--heartbeat", default="/tmp/loggen.heartbeat")
    s.add_argument("--max-age", type=float, default=60)
    s.set_defaults(fn=cmd_health)

    args = p.parse_args(argv)
    _setup_logging(args.log_level)
    try:
        return args.fn(args)
    except ConfigError as e:
        print(f"configuration error: {e}", file=sys.stderr)
        return 2
