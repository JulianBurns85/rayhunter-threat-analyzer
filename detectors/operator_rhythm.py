#!/usr/bin/env python3
"""
OperatorRhythmProfiler — Temporal pattern analysis across multi-day captures.
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import math
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detectors.base import BaseDetector, make_finding


def binom_sf(k: int, n: int, p: float) -> float:
    """Return P(X >= k) for X ~ Binomial(n, p)."""
    if n < 0:
        raise ValueError("n must be non-negative")
    if not 0 <= p <= 1:
        raise ValueError("p must be between 0 and 1")
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    if p == 0:
        return 0.0
    if p == 1:
        return 1.0

    tail = 0.0
    term = math.comb(n, k) * (p ** k) * ((1.0 - p) ** (n - k))
    tail += term
    for i in range(k + 1, n + 1):
        term *= (n - i + 1) / i * (p / (1.0 - p))
        tail += term

    # Floating-point recurrence can produce a value infinitesimally above 1.
    return min(1.0, max(0.0, tail))


ACMA_INSPECTION_DATE = datetime(2026, 5, 8, tzinfo=timezone.utc)
VICPOL_REFERRAL_DATE = datetime(2026, 3, 31, tzinfo=timezone.utc)
EARLIEST_KNOWN_ATTACK = datetime(2026, 1, 23, tzinfo=timezone.utc)

AEST = timezone(timedelta(hours=10))
AEDT = timezone(timedelta(hours=11))


class OperatorRhythmProfiler(BaseDetector):
    """
    Extracts temporal activity patterns over multi-day event series.
    Requires at least 5 distinct days of coverage and caps severity at MEDIUM
    and confidence below CONFIRMED.
    """

    name = "OperatorRhythmProfiler"
    description = "Temporal pattern analysis over multi-day captures"
    min_days: int = 5

    ATTACK_TYPES = {
        "rrcconnectionreconfiguration",
        "identityrequest",
        "authenticationreject",
        "attachreject",
        "trackingareaupdatereject",
        "rrcconnectionrelease",
        "securitymodecmd",
        "uecapabilityenquiry",
        "ueinformationrequest",
    }
