import json
from pathlib import Path
from typing import Dict, List, Optional
from .base import BaseDetector, make_finding


class RogueTowerDetector(BaseDetector):
    name = "RogueTowerDetector"

    def __init__(self, cfg: dict):
        super().__init__(cfg)
        self.mcc = cfg.get("network", {}).get("mcc", "505")
        self.mnc = cfg.get("network", {}).get("mnc", "001")
        detection = cfg.get("detection", {})
        rogue_cfg = detection.get("rogue_tower", {})
        earfcn_cfg = detection.get("earfcn_anomaly", {})
        self.analyst_cids = set(str(x) for x in rogue_cfg.get("known_rogue_cids", []))
        self.analyst_enbs = set(int(x) for x in rogue_cfg.get("known_rogue_enbs", []) if str(x).isdigit())
        self.watchlist_cids = set(str(x) for x in rogue_cfg.get("watchlist_cids", []))
        self.known_rogue_earfcns = set(earfcn_cfg.get("known_rogue_earfcns", []))
        self.opencellid_cfg = cfg.get("opencellid", {})
        self._cell_cache = self._load_cache()

    def analyze(self, events: List[Dict]) -> List[Dict]:
        findings = []
        cells = self._collect_cells(events)

        for cell in cells:
            cid = cell.get("cell_id")
            cid_text = str(cid) if cid is not None else None

            if cid_text in self.analyst_cids:
                findings.append(make_finding(self.name,
                    f"Cell {cid_text} is on the analyst rogue list",
                    f"Observed Cell ID {cid_text} matches the analyst-maintained rogue list.",
                    "HIGH", "PROBABLE", "Analyst rogue-cell list",
                    [f"CID={cid_text}"], events=cell["events"]))

            if cid_text and cid_text.isdigit():
                try:
                    enb = int(cid_text) // 256
                    if enb in self.analyst_enbs:
                        findings.append(make_finding(self.name,
                            f"{cid_text} is on the analyst rogue list",
                            f"Cell ID {cid_text} belongs to eNB {enb}, an analyst-listed rogue eNB.",
                            "HIGH", "PROBABLE", "Analyst rogue eNB mapping",
                            [f"CID={cid_text} eNB={enb}"], events=cell["events"]))
                except (ValueError, OverflowError):
                    pass

            if cid_text in self.watchlist_cids:
                findings.append(make_finding(self.name,
                    f"Watchlist cell {cid_text}",
                    f"Observed Cell ID {cid_text} is on the analyst watchlist.",
                    "MEDIUM", "SUSPECTED", "Analyst watchlist",
                    [f"CID={cid_text}"], events=cell["events"]))

            earfcns = cell.get("earfcns", set())
            earfcn = cell.get("earfcn")
            if earfcn is not None:
                earfcns = set(earfcns) | {earfcn}
            for fc in sorted(earfcns, key=str):
                if fc in self.known_rogue_earfcns:
                    findings.append(make_finding(self.name,
                        f"Known rogue EARFCN {fc} observed",
                        f"EARFCN {fc} is on the analyst rogue-frequency list.",
                        "HIGH", "PROBABLE", "Analyst EARFCN list",
                        [f"EARFCN={fc}"], events=cell["events"]))

            for fc in sorted(earfcns, key=str):
                try:
                    fc_int = int(fc)
                except (TypeError, ValueError):
                    continue
                mnc = str(cell.get("mnc") or self.mnc).lstrip("0") or "0"
                if mnc == "3" and 3450 <= fc_int <= 3799:
                    continue
                if mnc == "1" and 3450 <= fc_int <= 3799:
                    findings.append(make_finding(self.name,
                        f"EARFCN {fc_int} outside Telstra operating bands",
                        f"EARFCN {fc_int} is outside the listed Telstra LTE bands.",
                        "HIGH", "PROBABLE", "EARFCN anomaly",
                        [f"EARFCN={fc_int} MNC=001"], events=cell["events"]))

            rsrp = cell.get("rsrp")
            try:
                rsrp_num = float(str(rsrp).replace("dBm", "" ).strip())
            except (TypeError, ValueError):
                rsrp_num = None
            if rsrp_num is not None and rsrp_num > -55:
                findings.append(make_finding(self.name,
                    f"Abnormally Strong Signal (RSRP={rsrp_num:.1f} dBm)",
                    "The observed RSRP is abnormally strong.",
                    "MEDIUM", "SUSPECTED", "Signal overpower",
                    [f"RSRP={rsrp_num}"], events=cell["events"]))

        return findings

    def _collect_cells(self, events):
        result = {}
        for event in events:
            cid = event.get("cell_id")
            earfcn = event.get("earfcn")
            pci = event.get("pci")
            if cid is None and (pci is not None or earfcn is not None):
                continue
            if cid is None:
                continue
            key = str(cid)
            if key not in result:
                result[key] = {"cell_id": cid, "earfcn": earfcn,
                               "earfcns": set(), "mnc": event.get("mnc") or self.mnc,
                               "rsrp": event.get("rsrp"), "events": []}
            result[key]["events"].append(event)
            if earfcn is not None:
                result[key]["earfcns"].add(earfcn)
            rsrp = event.get("rsrp")
            try:
                if rsrp is not None:
                    rsrp_num = float(str(rsrp).replace("dBm", "").strip())
                    old = result[key]["rsrp"]
                    if old is None:
                        result[key]["rsrp"] = rsrp_num
                    else:
                        try:
                            result[key]["rsrp"] = max(float(str(old).replace("dBm", "").strip()), rsrp_num)
                        except (TypeError, ValueError):
                            pass
            except (TypeError, ValueError):
                pass
        return list(result.values())

    def _lookup_opencellid(self, cell_id, mcc, mnc, tac):
        key = f"{mcc}-{mnc}-{cell_id}-{tac}"
        if key in self._cell_cache:
            return self._cell_cache[key]
        if not self.opencellid_cfg.get("api_key"):
            return {}
        import requests
        try:
            response = requests.get("https://opencellid.org/cell/get", params={
                "token": self.opencellid_cfg["api_key"], "mcc": mcc, "mnc": mnc,
                "lac": tac or 0, "cellid": cell_id, "format": "json"},
                timeout=self.opencellid_cfg.get("timeout_seconds", 5))
            data = response.json()
            if data.get("status") == "ok":
                self._cell_cache[key] = data
                self._save_cache()
                return data
            message = str(data.get("message", "")).lower()
            if "not found" in message or "no cell" in message:
                return "NOT_FOUND"
            return {}
        except Exception:
            return {}

    def _load_cache(self):
        try:
            with open(self.opencellid_cfg.get("cache_file", "cell_cache.json")) as handle:
                return json.load(handle)
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def _save_cache(self):
        try:
            with open(self.opencellid_cfg.get("cache_file", "cell_cache.json"), "w") as handle:
                json.dump(self._cell_cache, handle)
        except Exception:
            pass
