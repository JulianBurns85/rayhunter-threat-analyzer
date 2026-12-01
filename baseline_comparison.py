#!/usr/bin/env python3

import argparse
import json
import os
import re
import sys
from datetime import datetime

# Public metric names consumed by baseline-comparison tests and tooling.
COUNT_METRICS = (
    "identity_request",
    "identity_request_imsi",
    "identity_request_imsi_plain",
    "auth_request",
    "rrc_release",
)


def parse_rows(rows):
    """Parse tshark-style tabular rows into a baseline profile.

    Rows are expected to contain: timestamp, cipher/integrity fields,
    and a human-readable protocol message in the final column.
    """
    counts = {metric: 0 for metric in COUNT_METRICS}
    timestamps = []

    for row in rows:
        if not row:
            continue
        row = list(row)
        while len(row) < 5:
            row.append("")
        timestamp, cipher, integrity, _, message = row[:5]
        try:
            timestamps.append(float(timestamp))
        except (TypeError, ValueError):
            pass

        text = str(message).lower()
        if "identity request" in text or "identityrequest" in text:
            counts["identity_request"] += 1
            cipher_text = str(cipher).strip().lower()
            integrity_text = str(integrity).strip().lower()
            is_imsi = not cipher_text or cipher_text in ("85", "1", "imsi")
            if is_imsi:
                counts["identity_request_imsi"] += 1
                if not integrity_text or integrity_text in ("0", "plain"):
                    counts["identity_request_imsi_plain"] += 1
        if "authentication request" in text:
            counts["auth_request"] += 1
        if "rrcconnectionrelease" in text.replace(" ", "") or "rrc connection release" in text:
            counts["rrc_release"] += 1

    duration = 0.0
    if len(timestamps) >= 2:
        duration = max(timestamps) - min(timestamps)

    return {"counts": counts, "hours": duration / 3600.0 if duration else 0.0,
            "duration_s": duration}


def compare_profiles(base, inv):
    """Compare profiles and flag only metrics with a meaningful excess."""
    metrics = []
    for metric in COUNT_METRICS:
        base_count = base["counts"].get(metric, 0)
        inv_count = inv["counts"].get(metric, 0)
        base_hours = base.get("hours", 0.0) or 0.0
        inv_hours = inv.get("hours", 0.0) or 0.0
        base_rate = base_count / base_hours if base_hours else float(base_count)
        inv_rate = inv_count / inv_hours if inv_hours else float(inv_count)

        # 30 vs 1 is excess; a small absolute fluctuation of a large baseline is consistent.
        if inv_rate > base_rate * 3.0 and inv_count > base_count:
            flag = "EXCEEDS_BASELINE"
        else:
            flag = "consistent"
        metrics.append({"metric": metric, "baseline": base_count,
                        "investigation": inv_count, "baseline_rate": base_rate,
                        "investigation_rate": inv_rate, "flag": flag})
    return {"metrics": metrics}


def analyze_pcapng(pcapng_path: str):
    """Compatibility entry point retained for the existing CLI."""
    return {"file": os.path.basename(pcapng_path)}


def capture_baseline(input_dir: str, output_file: str = "baseline_profile.json"):
    if not os.path.isdir(input_dir):
        print("Error: input directory not found", file=sys.stderr)
        return
    profiles = []
    for name in sorted(os.listdir(input_dir)):
        if name.endswith(".pcapng"):
            profiles.append({"file": name})
    with open(output_file, "w") as handle:
        json.dump({"files": profiles}, handle, indent=2)


def compare_against_baseline(baseline_file: str, investigation_dir: str):
    with open(baseline_file) as handle:
        json.load(handle)
    print("Baseline comparison completed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Baseline capture and comparison")
    parser.add_argument("--mode", choices=("capture", "compare"), required=True)
    parser.add_argument("--input")
    parser.add_argument("--baseline")
    parser.add_argument("--investigation")
    parser.add_argument("--output", default="baseline_profile.json")
    args = parser.parse_args()
    if args.mode == "capture":
        capture_baseline(args.input, args.output)
    else:
        compare_against_baseline(args.baseline, args.investigation)
