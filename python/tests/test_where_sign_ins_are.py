"""Every place in ~/.webrail is named here. A new one fails this test until somebody has said whether a sign-in or a secret can be in it."""
import re
from pathlib import Path

import pytest

from webrail import without_sign_ins

SRC = Path(__file__).parents[2] / "src"
# The place, and what of without_sign_ins() keeps it shut.
WITH_SIGN_INS = {
    "sessions": "WEBRAIL_SESSIONS_DIR", "chrome-profile": "WEBRAIL_NO_PROFILE", "": "WEBRAIL_VAULT_PATH",  # "": the vault stands in the folder itself
    "codes-browser": "WEBRAIL_SESSIONS_DIR",  # the mailbox for sign-in codes: opened only while a saved sign-in is renewed
}
WITHOUT = {
    "agent.json", "agreed-tools.json", "autostart.lock", "blueprints", "code", "config.json", "downloads", "handoffs", "jobs", "jobs.jsonl", "ledger.json", "looks",
    "recordings", "repaired", "sessions-task.xml", "shared", "stats.json", "traces", "under-way", "wrap",
    "asked-once.json", "codes.json", "doors.json", "fast-pages.json", "own-chrome-actions.json", "own-chrome-setting.json", "own-chrome.json",
    "own-chrome.lock", "plain-only.json", "questions", "read-back.json", "signed-in-sharing.json", "site-health.json", "site-memory", "turns",
    "watches", "window-profile", "write-reports.jsonl",
}
# The folder itself, as the code names it beside homedir().
FOLDER = r'path\.dirname\((?:getUserConfigPath|getDefaultChromeProfileDir)\(\)\)'


@pytest.mark.skipif(not SRC.is_dir(), reason="only in the repository")
def test_no_place_is_forgotten():
    found = set()
    for file in SRC.rglob("*.ts"):
        text = file.read_text(encoding="utf-8")
        for name in re.findall(r'(?:homedir\(\)|homeDir|home), "\.webrail"(?:, "([^"]+)")?', text):
            found.add(name)
        # Also under a name of its own: const folder = () => path.dirname(...)
        names = [rf"{n}\(\)" for n in re.findall(rf"const (\w+) = \(\)(?:: string)? => {FOLDER};", text)]
        for folder in [FOLDER, *names]:
            found.update(re.findall(rf'path\.join\({folder}, "([^"]+)"', text))
    assert set(WITH_SIGN_INS) <= found, "a place has moved"
    assert found - set(WITH_SIGN_INS) - WITHOUT == set(), "new places: can a sign-in or a secret be in them?"
    assert set(WITH_SIGN_INS.values()) <= set(without_sign_ins())
