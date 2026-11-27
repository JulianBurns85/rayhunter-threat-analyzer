from typing import List, Dict
from .base import BaseDetector, make_finding


class IdentityHarvestDetector(BaseDetector):
    name = "IdentityHarvestDetector"
    description = "Detects abnormal IMSI/IMEI/IMEISV identity-request patterns"

    def __init__(self, cfg: dict):
        super().__init__(cfg)
        detection = cfg.get("detection", {}).get("identity_harvest", {})
        self.window = detection.get("window_seconds", cfg.get("thresholds", {}).get("identity_request_window_seconds", 120))
        self.max_normal = detection.get("max_requests", cfg.get("thresholds", {}).get("identity_request_max_normal", 2))

    def analyze(self, events: List[Dict]) -> List[Dict]:
        findings = []
        requests = self.filter_by_type(events, ["Identity Request"])
        if not requests:
            return findings

        imsi = [e for e in requests if e.get("identity_type") in ("IMSI", None)]
        imeisv = [e for e in requests if e.get("identity_type") in ("IMEISV", "IMEI/IMEISV")]
        imei = [e for e in requests if e.get("identity_type") == "IMEI"]
        tmsi = [e for e in requests if e.get("identity_type") in ("TMSI", "GUTI")]

        for e in imeisv:
            security_header = e.get("security_header_type")
            if security_header == 2:
                findings.append(make_finding(
                    self.name, "IMEISV Identity Request (Protected Session)",
                    "An IMEISV identity request was observed in a protected session context.",
                    "LOW", "SUSPECTED", "Identity Request", self._format(requests), events=[e]))
                continue
            findings.append(make_finding(
                self.name, f"IMEISV Device Identity Requested — {len(imeisv)} Event(s)",
                f"{len(imeisv)} IMEISV Identity Request(s) were observed.",
                "MEDIUM", "PROBABLE", "IMEISV identity harvesting",
                self._format(imeisv), events=imeisv))
            break

        if imei:
            findings.append(make_finding(
                self.name, f"IMEI Hardware Identity Requested — {len(imei)} Event(s)",
                f"{len(imei)} IMEI Identity Request(s) were observed.",
                "HIGH", "PROBABLE", "IMEI identity harvesting",
                self._format(imei), events=imei))

        valid = [self.parse_timestamp(e) for e in imsi if self.parse_timestamp(e) > 0]
        valid.sort()
        count_in_window = 0
        if valid:
            left = 0
            for right, ts in enumerate(valid):
                while ts - valid[left] > self.window:
                    left += 1
                count_in_window = max(count_in_window, right - left + 1)
        else:
            count_in_window = 0

        if count_in_window > self.max_normal:
            findings.append(make_finding(
                self.name, "Repeated IMSI Identity Requests",
                f"{count_in_window} IMSI Identity Requests occurred within {self.window} seconds.",
                "HIGH", "PROBABLE", "Repeated identity harvesting",
                self._format(imsi), events=imsi))

        elif len(imsi) == 1 and valid:
            findings.append(make_finding(
                self.name, "IMSI Identity Request Observed (Single)",
                "A single timed IMSI Identity Request was observed.",
                "LOW", "SUSPECTED", "Identity Request",
                self._format(imsi), events=imsi))

        attach = self.filter_by_type(events, ["Attach Request", "Tracking Area Update Request"])
        all_requests = imsi + imeisv + imei + tmsi
        unprovoked = [e for e in all_requests if e.get("identity_type") not in ("TMSI", "GUTI")]
        timed_unprovoked = [e for e in unprovoked if self.parse_timestamp(e) > 0]
        if not attach and timed_unprovoked:
            findings.append(make_finding(
                self.name, "Unprovoked Identity Request — No Prior Attach",
                f"{len(timed_unprovoked)} timed Identity Request(s) had no preceding Attach or TAU Request.",
                "HIGH", "PROBABLE", "Unprovoked identity solicitation",
                self._format(timed_unprovoked), events=timed_unprovoked))

        auth_rejects = self.filter_by_type(events, ["Authentication Reject"])
        if auth_rejects:
            for reject in auth_rejects:
                reject_ts = self.parse_timestamp(reject)
                if not reject_ts:
                    continue
                nearby = [r for r in all_requests if 0 < abs(self.parse_timestamp(r) - reject_ts) < 10]
                if nearby:
                    findings.append(make_finding(
                        self.name, "Identity Request Following Authentication Reject",
                        "An Identity Request followed an Authentication Reject within 10 seconds.",
                        "HIGH", "PROBABLE", "Reject followed by identity request",
                        self._format([reject] + nearby), events=[reject] + nearby))
                    break

        return findings

    def _format(self, events):
        evidence = []
        for event in events[:6]:
            timestamp = event.get("timestamp") or event.get("raw", {}).get("packet_timestamp", "?")
            evidence.append(f"[{timestamp}] Identity Request id_type={event.get('identity_type', 'unknown')}")
        return evidence
