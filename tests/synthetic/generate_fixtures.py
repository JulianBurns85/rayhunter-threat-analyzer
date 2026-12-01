from pathlib import Path
import struct
import time

try:
    from scapy.all import Ether, IP, UDP, Raw, wrpcapng
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

GSMTAP_PORT = 4729

def _gsmtap_hdr(
    payload_type: int = 0x01,
    arfcn: int = 1550,
    timeslot: int = 0,
    frame_nr: int = 100,
    sig_dbm: int = -65,
    snr_db: int = 20,
) -> bytes:
    # 16-byte GSMTAP v2 header (hdr_len_div4 = 4 => 16 bytes)
    sig_signed = max(-128, min(127, int(sig_dbm)))
    snr_byte = max(0, min(255, int(snr_db)))
    return struct.pack(
        "!BBBBBBHbBIBB",
        2,
        4,
        payload_type & 0xFF,
        timeslot & 0xFF,
        0,
        0,
        arfcn & 0xFFFF,
        sig_signed,
        snr_byte,
        frame_nr & 0xFFFFFFFF,
        0,
        0,
    )

def build_fixtures(out_dir: Path = Path("tests/synthetic")) -> list[Path]:
    if not SCAPY_AVAILABLE:
        raise RuntimeError("scapy is not installed in this Python environment")

    out_dir.mkdir(parents=True, exist_ok=True)
    base_ts = int(time.time()) - 3600

    # EPS NAS security header 0x07 + NAS message type:
    #   0x55 = Identity Request (3rd byte low nibble 0x01 => IMSI)
    #   0x5C = Security Mode Command
    #   0x54 = Authentication Reject
    cases = {
        "synth_eea0_null_cipher.pcapng": [
            (0.0, b"\x07\x5c\x00\x00"),
        ],
        "synth_pre_security_imsi.pcapng": [
            (0.0, b"\x07\x55\x01"),
            (1.0, b"\x07\x5c\x00\x00"),
        ],
        "synth_2g_redirect.pcapng": [
            (0.0, b"\x07\x54"),
        ],
    }

    written = []
    for fname, frames in cases.items():
        pkts = []
        for idx, (offset, payload) in enumerate(frames):
            pkt = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="127.0.0.1", dst="127.0.0.1")
                / UDP(sport=50000 + idx, dport=GSMTAP_PORT)
                / Raw(load=_gsmtap_hdr(frame_nr=1000 + idx) + payload)
            )
            pkt.time = base_ts + offset
            pkts.append(pkt)
        target = out_dir / fname
        wrpcapng(str(target), pkts)
        written.append(target)
    return written

if __name__ == "__main__":
    files = build_fixtures()
    for f in files:
        print(f"[WROTE] {f}")
