import os
import random
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session", autouse=True)
def _env(tmp_path_factory):
    base = tmp_path_factory.mktemp("loggen")
    os.environ.update({
        "LOGGEN_TEMPLATES": str(ROOT / "templates"),
        "LOGGEN_CACHE": str(base / "cache"),
        "LOGGEN_STATE": str(base / "state"),
        "LOGGEN_PCAP_DIR": str(base / "pcap"),
        "LOGGEN_OUTPUT_DIR": str(base / "out"),
        "SYSLOG_ENABLED": "false",
        "LOGGEN_FILES": "false",
        "LOGGEN_PCAP": "true",
    })
    yield base


@pytest.fixture()
def app():
    from loggen.engine import App
    return App(str(ROOT / "config" / "generator.yml"), seed=42, outputs_override=[])


@pytest.fixture()
def inv(app):
    return app.inv


@pytest.fixture()
def rng():
    return random.Random(7)
