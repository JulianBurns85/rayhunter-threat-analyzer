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
    flat = " ".join(output.split())

    assert res.returncode == 0, f"main.py crashed:\n{output}"
    assert "THREAT LEVEL: HIGH" not in output, "False HIGH on baseline corpus"
    assert "COVERAGE: Sessions:" in output, "Coverage panel missing from output"

    fusion_block = output.split("PLATFORM FUSION ENGINE")[-1].split("PHASE 2b")[0]
    assert "Multi-sector macro (NOT rotation)" not in fusion_block

    assert "Cipher Negotiation — CLEAN (EEA0 0%, 0 encrypted attaches)" not in flat
    assert "Cipher posture is NOT TESTABLE" in flat
    assert "exceeds legitimate network maximum by -" not in flat

    # Neutral wording checks
    assert "becoming more aggressive" not in flat
    assert "conscious operational response" not in flat
    assert "neighbouring property" not in flat
    assert "AFP submission" not in flat
