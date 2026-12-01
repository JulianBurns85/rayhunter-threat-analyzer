from typing import List, Dict
from .base import BaseDetector, make_finding


def _is_genuine_smc(event: dict) -> bool:
    msg = str(event.get("msg_type") or "").strip().lower()
    return "security mode command" in msg


class CipherDowngradeDetector(BaseDetector):
    name = "CipherDowngradeDetector"

    def analyze(self, events: List[Dict]) -> List[Dict]:
        findings = []

        full_null = [e for e in events if _is_genuine_smc(e)
                     and str(e.get("cipher_alg") or "").upper() == "EEA0"
                     and str(e.get("integrity_alg") or "").upper() == "EIA0"]
        if full_null:
            findings.append(make_finding(self.name, "Full Null-Cipher Attack (EEA0 + EIA0)",
                f"{len(full_null)} explicit Security Mode Command(s) selected EEA0 and EIA0.",
                "CRITICAL", "CONFIRMED", "Null cipher downgrade",
                self._fmt(full_null), events=full_null))

        eea0_only = [e for e in events if _is_genuine_smc(e)
                     and str(e.get("cipher_alg") or "").upper() == "EEA0"
                     and str(e.get("integrity_alg") or "").upper() not in ("", "EIA0")]
        if eea0_only:
            findings.append(make_finding(self.name, "Null Encryption Negotiated (EEA0)",
                f"{len(eea0_only)} explicit Security Mode Command(s) selected EEA0.",
                "HIGH", "CONFIRMED", "EEA0 cipher downgrade",
                self._fmt(eea0_only), events=eea0_only))

        release_types = self.filter_by_type(events, ["RRC Connection Release"])
        geran_releases = [e for e in release_types if e.get("has_geran_redirect")]
        if geran_releases:
            findings.append(make_finding(self.name, "Forced 2G Downgrade (GERAN Redirect)",
                f"{len(geran_releases)} RRC Connection Release(s) explicitly carried a GERAN redirect.",
                "CRITICAL", "CONFIRMED", "LTE to GERAN downgrade",
                self._fmt(geran_releases), events=geran_releases))

        smc_events = self.filter_by_type(events, ["Security Mode Command"])
        auth_events = self.filter_by_type(events, ["Authentication Request", "Authentication Response"])
        if smc_events and not auth_events:
            findings.append(make_finding(self.name, "Security Mode Command Without Prior Authentication",
                "A Security Mode Command was observed without a preceding authentication sequence.",
                "HIGH", "PROBABLE", "Unauthenticated security setup",
                self._fmt(smc_events[:3]), events=smc_events))

        return findings

    def _fmt(self, events):
        return [f"[{e.get('timestamp', '?')}] {e.get('msg_type', '?')} cipher={e.get('cipher_alg', '?')} integrity={e.get('integrity_alg', '?')}" for e in events[:6]]
