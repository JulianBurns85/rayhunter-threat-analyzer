from datetime import datetime, timezone
from typing import List, Dict
from .base import BaseDetector, make_finding


def binom_sf(k, n, p):
    import math
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    tail = 0.0
    for i in range(k, n + 1):
        tail += math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i))
    return tail


class OperatorRhythmProfiler(BaseDetector):
    name = "OperatorRhythmProfiler"

    def analyze(self, events: List[Dict]) -> List[Dict]:
        timestamps = []
        for event in events:
            value = event.get("timestamp")
            try:
                if isinstance(value, (int, float)):
                    timestamps.append(datetime.fromtimestamp(float(value), tz=timezone.utc))
                elif isinstance(value, str):
                    timestamps.append(datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc))
            except (ValueError, TypeError, OSError):
                pass

        unique_days = len({ts.date() for ts in timestamps})
        if unique_days < 7 or len(timestamps) < 50:
            return []

        hour_counts = {h: 0 for h in range(24)}
        weekday_count = 0
        for ts in timestamps:
            hour_counts[ts.hour] += 1
            if ts.weekday() < 5:
                weekday_count += 1

        total = len(timestamps)
        business = sum(hour_counts[h] for h in range(8, 18))
        business_ratio = business / total
        weekday_ratio = weekday_count / total

        evidence = [
            f"Total attack events analysed: {total:,}",
            f"Unique capture days: {unique_days}",
            f"Business hours (08:00-18:00 UTC): {business_ratio:.1%}",
            f"Weekday ratio: {weekday_ratio:.1%}",
        ]

        operator_pattern = sum((business_ratio > 0.6, weekday_ratio > 0.7))
        severity = "MEDIUM" if operator_pattern >= 2 else "LOW"
        confidence = "PROBABLE" if operator_pattern >= 2 else "SUSPECTED"

        return [make_finding(
            self.name,
            "Operator Behavioral Fingerprint",
            f"Temporal profile extracted across {unique_days} days from {total} events.",
            severity, confidence,
            "Chronological behavioral analysis", evidence, events=events[:])]
