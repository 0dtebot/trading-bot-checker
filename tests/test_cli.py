import json
import os
import subprocess
import sys

from trading_bot_checker import scan_path

HERE = os.path.dirname(os.path.abspath(__file__))
BROKEN = os.path.join(HERE, "..", "examples", "broken_bot")


def _status(result, check_id):
    return next(c["status"] for c in result["checks"] if c["id"] == check_id)


def test_broken_example_is_flagged():
    result = scan_path(BROKEN)
    assert result["files_scanned"] == 1
    assert _status(result, "half-days") in ("FAIL", "WARN")
    assert _status(result, "exit-confirm") in ("FAIL", "WARN")
    assert _status(result, "swallowed-errors") in ("FAIL", "WARN")


def test_cli_json_and_strict_exit_code():
    out = subprocess.run([sys.executable, "-m", "trading_bot_checker", BROKEN, "--json", "--no-report", "--strict"],
                         capture_output=True, text=True)
    data = json.loads(out.stdout)
    assert data["tool"] == "trading-bot-checker"
    assert out.returncode == 1          # --strict: any FAIL -> exit code 1


def test_empty_folder(tmp_path):
    result = scan_path(str(tmp_path))
    assert result["files_scanned"] == 0
