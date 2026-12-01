import subprocess
import sys
from pathlib import Path

BASELINE_DIR = Path("tests/baseline_no_alert")

def test_baseline_captures_never_report_high():
    cmd = [
        sys.executable, "main.py",
        "--config", "config.yaml",
        "--dir", str(BASELINE_DIR),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    output = res.stdout + res.stderr

    assert res.returncode == 0, f"main.py crashed:\n{output}"
    assert "THREAT LEVEL: HIGH" not in output, "False HIGH on baseline corpus"
    assert "Multi-sector macro (NOT rotation)" not in output.split("PLATFORM FUSION ENGINE")[-1]
    assert "Cipher Negotiation — CLEAN (EEA0 0%, 0 encrypted attaches)" not in output
    assert "exceeds legitimate network maximum by -" not in output
