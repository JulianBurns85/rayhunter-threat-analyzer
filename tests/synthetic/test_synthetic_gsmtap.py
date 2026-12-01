from pathlib import Path
import sys
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from parsers.pcap_parser import PcapParser
from detectors.identity_harvest import IdentityHarvestDetector
from detectors.cipher_downgrade import CipherDowngradeDetector

SYNTH_DIR = Path("tests/synthetic")

EXPECTED_FIXTURES = [
    "synth_eea0_null_cipher.pcapng",
    "synth_pre_security_imsi.pcapng",
    "synth_2g_redirect.pcapng",
]

def test_synthetic_fixtures_exist_and_non_empty():
    for fname in EXPECTED_FIXTURES:
        p = SYNTH_DIR / fname
        assert p.exists(), f"Missing fixture: {p}"
        assert p.stat().st_size > 0, f"Empty fixture: {p}"

def test_synthetic_fixture_parsing_smoke():
    try:
        from scapy.all import rdpcap
    except ImportError:
        pytest.skip("scapy not installed")

    for fname in EXPECTED_FIXTURES:
        pkts = rdpcap(str(SYNTH_DIR / fname))
        assert len(pkts) >= 1

def test_pcap_parser_extracts_synthetic_gsmtap_events():
    parser = PcapParser({})

    smc_events = parser.parse(str(SYNTH_DIR / "synth_eea0_null_cipher.pcapng"))
    assert [e.get("msg_type") for e in smc_events] == ["Security Mode Command"]

    imsi_events = parser.parse(str(SYNTH_DIR / "synth_pre_security_imsi.pcapng"))
    assert [(e.get("msg_type"), e.get("identity_type")) for e in imsi_events] == [
        ("Identity Request", "IMSI"),
        ("Security Mode Command", None),
    ]

    auth_rej_events = parser.parse(str(SYNTH_DIR / "synth_2g_redirect.pcapng"))
    assert [e.get("msg_type") for e in auth_rej_events] == ["Authentication Reject"]

def test_detectors_emit_expected_synthetic_findings():
    parser = PcapParser({})

    smc_events = parser.parse(str(SYNTH_DIR / "synth_eea0_null_cipher.pcapng"))
    assert IdentityHarvestDetector({}).analyze(smc_events) == []
    assert CipherDowngradeDetector({}).analyze(smc_events) == []

    imsi_events = parser.parse(str(SYNTH_DIR / "synth_pre_security_imsi.pcapng"))
    id_findings = IdentityHarvestDetector({}).analyze(imsi_events)
    assert any(
        f.get("technique") == "Unprovoked Identity Solicitation"
        and f.get("severity") == "HIGH"
        and f.get("confidence") == "PROBABLE"
        for f in id_findings
    )

    auth_rej_events = parser.parse(str(SYNTH_DIR / "synth_2g_redirect.pcapng"))
    assert IdentityHarvestDetector({}).analyze(auth_rej_events) == []
    assert CipherDowngradeDetector({}).analyze(auth_rej_events) == []
