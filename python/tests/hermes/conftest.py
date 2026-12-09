"""Load the plugin through the real discovery of a Hermes Agent checkout.

Set `HERMES_AGENT_SRC` to a hermes-agent checkout (tested with v1.0.0) and run pytest in an
environment with its dependencies. Without it, the tests in this folder are skipped.

`pytest_configure` runs before a test module imports Hermes. Hermes reads `HERMES_HOME` when
its modules load, so the plugin copy must be in place by then.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

PLUGIN_SOURCE = Path(__file__).resolve().parents[2] / "aptos_inference_hermes"
PLUGIN_NAME = "aptos-inference"  # `name` in plugin.yaml

_source = os.environ.get("HERMES_AGENT_SRC", "").strip()
if _source:
    sys.path.insert(0, str(Path(_source).expanduser().resolve()))
else:
    collect_ignore_glob = ["test_*.py"]


def pytest_configure(config: pytest.Config) -> None:
    if not _source:
        return
    home = tempfile.TemporaryDirectory(prefix="aptos-hermes-home-")
    config.add_cleanup(home.cleanup)
    target = Path(home.name) / "plugins" / PLUGIN_NAME
    shutil.copytree(PLUGIN_SOURCE, target, ignore=shutil.ignore_patterns("__pycache__"))
    patch = pytest.MonkeyPatch()
    config.add_cleanup(patch.undo)
    patch.setenv("HERMES_HOME", home.name)
