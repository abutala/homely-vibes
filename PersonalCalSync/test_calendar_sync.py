"""Runs the Node test suite for calendar-sync.gs (Apps Script) under pytest."""

import shutil
import subprocess
from pathlib import Path


def test_calendar_sync_node_suite() -> None:
    node = shutil.which("node")
    assert node, "node is required: make setup installs it"
    # A file path, not the folder: Node 24 reads a folder argument as a module path.
    tests = Path(__file__).parent / "tests" / "calendar_sync.test.js"
    result = subprocess.run([node, "--test", str(tests)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
