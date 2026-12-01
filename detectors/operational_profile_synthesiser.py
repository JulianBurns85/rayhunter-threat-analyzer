from typing import List, Dict
from .base import BaseDetector, make_finding


class OperationalProfileSynthesiser(BaseDetector):
    name = "OperationalProfileSynthesiser"

    def __init__(self, cfg):
        super().__init__(cfg)
        self._all_findings = []

    def set_findings(self, findings):
        self._all_findings = findings

    def analyze(self, events: List[Dict]) -> List[Dict]:
        timestamps = [float(e["timestamp"]) for e in events
                      if isinstance(e.get("timestamp"), (int, float))]
        if not timestamps:
            return []

        span_days = (max(timestamps) - min(timestamps)) / 86400.0
        if not self._all_findings:
            severity, confidence = "LOW", "SUSPECTED"
        else:
            max_severity = max((f.get("severity", "LOW") for f in self._all_findings),
                               key=lambda s: {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}.get(s, 0))
            severity = "HIGH" if max_severity in ("HIGH", "CRITICAL") else "LOW"
            confidence = "PROBABLE"

        evidence = [f"Capture span: {span_days:.0f} day(s)",
                    f"Events analysed: {len(events):,}"]
        for finding in self._all_findings:
            count = finding.get("event_count")
            if count:
                evidence.append(f"{finding.get('title', 'Finding')}: {count} event(s)")

        return [make_finding(
            self.name, "Operational Profile", 
            "Operational profile synthesised from the available capture and findings.",
            severity, confidence,
            "Detector finding synthesis", evidence,
            events=events[:])]
