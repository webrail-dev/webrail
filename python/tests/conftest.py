import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1]))
FAKE = [sys.executable, str(Path(__file__).with_name("fake_server.py"))]


@pytest.fixture
def fake(tmp_path):
    """A client of the fake server, and what was asked of it."""
    from webrail import Webrail

    log = tmp_path / "log.jsonl"
    web = Webrail(FAKE, env={"FAKE_LOG": str(log)}, timeout=20)
    web.asked = lambda: [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    yield web
    web.close()


@pytest.fixture
def real_command(tmp_path):
    """How to start the built server of this repository, with an empty home, no window and no shared catalog."""
    cli = Path(os.environ.get("WEBRAIL_CLI", Path(__file__).parents[2] / "dist" / "cli.js"))
    if not cli.exists():
        pytest.skip("npm run build first")
    if "WEBRAIL_CLI" not in os.environ:
        # Inside the repository the server keeps what it learns in blueprints/. A copy of the build keeps it in the empty home, as an installed one does.
        root, app = cli.parents[1], tmp_path / "app"
        shutil.copytree(root / "dist", app / "dist")
        shutil.copytree(root / "starter-blueprints", app / "starter-blueprints")
        shutil.copy(root / "package.json", app)
        (app / "node_modules").symlink_to(root / "node_modules")
        cli = app / "dist" / "cli.js"
    env = {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "WEBRAIL_REGISTRY_URL": "http://127.0.0.1:9", "WEBRAIL_NO_WINDOW": "1", "WEBRAIL_NO_OWN_CHROME": "1", "WEBRAIL_KEYCHAIN": "off", "WEBRAIL_NO_AUTO_INIT": "1", "WEBRAIL_DISABLE_SHARE": "1", "WEBRAIL_DISABLE_STATS": "1", "WEBRAIL_ALLOW_LOCALHOST": "true"}
    return ["node", str(cli)], env, tmp_path


@pytest.fixture
def real(real_command):
    from webrail import Webrail

    command, env, _ = real_command
    with Webrail([*command, "mcp"], env=env, timeout=60) as web:
        yield web
