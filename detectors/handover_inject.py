from typing import List, Dict
from .base import BaseDetector, make_finding


class HandoverInjectDetector(BaseDetector):
    name = "HandoverInjectDetector"

    def analyze(self, events: List[Dict]) -> List[Dict]:
        findings = []
        candidates = [e for e in events
                      if e.get("has_mobility_control")
                      and "reconfigur" in str(e.get("msg_type", "")).lower()]

        verified = [e for e in candidates if e.get("target_pci") not in (None, "", "?")
                    and (e.get("t304") not in (None, "", "?", 0)
                         or e.get("target_earfcn") not in (None, "", "?"))]
        if not verified:
            return findings

        for handover in verified:
            source = handover.get("source_file")
            timestamp = self.parse_timestamp(handover)
            if not timestamp:
                continue

            file_reports = [e for e in events
                            if e.get("source_file") == source and e.get("has_measreport")]
            report_times = [self.parse_timestamp(e) for e in file_reports]
            report_times = [t for t in report_times if t > 0]

            if not report_times:
                findings.append(make_finding(
                    self.name,
                    "Handover present — MeasurementReport channel not assessable for this file",
                    "A decoded handover was observed in a file with no captured MeasurementReports.",
                    "INFO", "SUSPECTED", "Capture completeness",
                    [self._fmt(handover)], events=[handover]))
                continue

            has_prior = any(0 < timestamp - report_ts < 5.0 for report_ts in report_times)
            if has_prior:
                continue

            file_events = [e for e in events if e.get("source_file") == source]
            corroborated = any(
                str(e.get("cipher_alg") or "").upper() == "EEA0"
                or e.get("has_geran_redirect")
                for e in file_events)

            if corroborated:
                findings.append(make_finding(
                    self.name,
                    "Injected Handover — mobilityControlInfo Without MeasurementReport (corroborated)",
                    "A handover lacked a nearby MeasurementReport and had independent cipher/redirect corroboration.",
                    "CRITICAL", "PROBABLE", "Handover injection",
                    [self._fmt(handover)], events=[handover]))
            else:
                findings.append(make_finding(
                    self.name,
                    "Handover(s) Without Captured MeasurementReport — UNCONFIRMED",
                    "A handover lacked a nearby MeasurementReport, but no per-file cipher/redirect corroboration was found.",
                    "MEDIUM", "SUSPECTED", "Possible handover injection",
                    [self._fmt(handover)], events=[handover]))

        return findings

    def _fmt(self, event):
        return f"[{event.get('timestamp')}] targetPCI={event.get('target_pci')} EARFCN={event.get('target_earfcn')}"
