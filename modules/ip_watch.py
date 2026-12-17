"""Alerts for new addresses and changes at previously seen addresses.

Known IPs are stored in known_ips.json (project folder). The first scan builds a
silent baseline. After that every new internet IP raises an alert:
  NEW  - ordinary new address (added to the known list after the alert)
  HIGH - unusual port or a program not seen before; stays flagged and keeps
         alerting until you trust it from the menu.
A new IP is a reason to look, not proof of a problem.
"""
import ipaddress
import json
import os
import tempfile
import urllib.request
import warnings
from datetime import datetime
from pathlib import Path

from modules import connections
from modules.checks import CheckError
from modules.settings import SETTINGS

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "known_ips.json")
COMMON_PORTS = {str(port) for port in SETTINGS["common_ports"]}
MAX_LOOKUPS = 10  # owner lookups per scan (keeps scans fast)


def _validate(db):
    if not isinstance(db, dict):
        raise ValueError("Invalid history")
    for ip, row in db.items():
        ipaddress.ip_address(ip.strip("[]"))
        if not isinstance(row, dict) or row.get("status") not in ("known", "flagged", "trusted"):
            raise ValueError("Invalid IP status")
        for key in ("ports", "processes"):
            values = row.get(key)
            if not isinstance(values, list) or not values or not all(isinstance(v, str) and v for v in values):
                raise ValueError("Invalid IP observations")
        if not all(p.isdecimal() and 1 <= int(p) <= 65535 for p in row["ports"]):
            raise ValueError("Invalid port")
        if not all(isinstance(row.get(k), str) for k in ("first_seen", "last_seen", "owner")):
            raise ValueError("Invalid IP metadata")
        for field in ("first_seen", "last_seen"):
            datetime.fromisoformat(row[field])
    return db


def _read(path):
    with path.open(encoding="utf-8") as f:
        return _validate(json.load(f))


def _load():
    """Only two absent files mean first use. Never reset after a read error."""
    try:
        return _read(Path(DATA))
    except (FileNotFoundError, ValueError) as primary_error:
        try:
            db = _read(Path(str(DATA) + ".bak"))
        except FileNotFoundError:
            if isinstance(primary_error, FileNotFoundError):
                return None
            raise CheckError("Damaged IP history. Restore known_ips.json before scanning.") from primary_error
        except ValueError as exc:
            raise CheckError("IP history and backup are damaged. Files left unchanged.") from exc
        warnings.warn("IP history missing or damaged. Using the validated backup.", stacklevel=2)
        return db


def _replace(path, text):
    temp = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, prefix="known_ips.json.", suffix=".tmp", delete=False
    )
    try:
        with temp:
            temp.write(text)
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def _save(db):
    text = json.dumps(_validate(db), indent=2)
    _replace(Path(DATA), text)
    try:
        _replace(Path(str(DATA) + ".bak"), text)
    except OSError:
        warnings.warn("IP history saved, but its backup could not be updated.", stacklevel=2)


def _owner(ip):
    try:
        req = urllib.request.Request(f"https://ipinfo.io/{ip}/json", headers={"User-Agent": "simple-security-system"})
        with urllib.request.urlopen(req, timeout=5) as r:
            d = json.load(r)
        return f"{d.get('org', '?')} ({d.get('country', '?')})"
    except (OSError, ValueError, AttributeError):
        return "lookup failed"


def _observe(db, observations, *, baseline=False, lookup=False):
    """Compare against the previous snapshot before merging new observations."""
    by_ip = {}
    for c in observations:
        if c["Type"] != "internet":
            continue
        d = by_ip.setdefault(c["Remote IP"], {"ports": set(), "procs": set()})
        d["ports"].add(c["Port"])
        d["procs"].add(c["Process"])

    now = datetime.now().isoformat(timespec="seconds")
    known_procs = {p for e in db.values() if e["status"] != "flagged" for p in e["processes"]}
    alerts, lookups = [], 0

    for ip, info in by_ip.items():
        entry = db.get(ip)
        reasons = []
        new_ip = entry is None
        if entry is None:
            if not baseline:
                odd = sorted(info["ports"] - COMMON_PORTS)
                if odd:
                    reasons.append("Unusual port(s): " + ", ".join(odd))
                fresh = sorted(info["procs"] - known_procs)
                if fresh:
                    reasons.append("Program(s) not seen before: " + ", ".join(fresh))
            entry = {
                "first_seen": now,
                "last_seen": now,
                "ports": sorted(info["ports"]),
                "processes": sorted(info["procs"]),
                "owner": "",
                "status": "flagged" if reasons else "known",
            }
            db[ip] = entry
            if baseline:
                continue
            if lookup and lookups < MAX_LOOKUPS:
                entry["owner"] = _owner(ip)
                lookups += 1
        else:
            fresh = sorted(info["procs"] - set(entry["processes"]))
            added = info["ports"] - set(entry["ports"])
            if fresh:
                reasons.append("New program(s) at this IP: " + ", ".join(fresh))
            if added:
                reasons.append("New port(s) at this IP: " + ", ".join(sorted(added)))
            if fresh or added - COMMON_PORTS:
                entry["status"] = "flagged"
            entry["last_seen"] = now
            entry["ports"] = sorted(set(entry["ports"]) | info["ports"])
            entry["processes"] = sorted(set(entry["processes"]) | info["procs"])
        flagged = entry["status"] == "flagged"
        if new_ip or reasons or flagged:
            alerts.append({
                "Level": "HIGH" if flagged else "NEW",
                "IP": ip,
                "Ports": entry["ports"],
                "Programs": entry["processes"],
                "Owner": entry["owner"] or "not looked up",
                "Reasons": reasons or ["Still flagged and not trusted yet" if flagged else "First contact"],
            })
    return alerts


def scan():
    """Return (alerts, baseline_created, total_known_ips)."""
    db = _load()
    baseline = db is None
    if baseline:
        db = {}
    alerts = _observe(db, connections.get_connections(), baseline=baseline, lookup=True)
    _save(db)
    return alerts, baseline, len(db)


def assess(observations):
    """Include current changes in the score without writing history or looking up IPs."""
    db = _load()
    if db is None:
        raise CheckError("No IP baseline yet. Run option 8 to create one.")
    _observe(db, observations)
    return [ip for ip, row in db.items() if row["status"] == "flagged"]


def flagged_ips():
    db = _load() or {}
    return [ip for ip, e in db.items() if e["status"] == "flagged"]


def trust(ip):
    db = _load() or {}
    if ip not in db or db[ip]["status"] != "flagged":
        return False
    db[ip]["status"] = "trusted"
    _save(db)
    return True
