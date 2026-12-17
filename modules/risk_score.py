"""Overall risk score (0-100, higher = more risk) built from the other checks.

Each area adds points, with a cap so one noisy area cannot dominate:
  Wi-Fi            UNSAFE +25, WEAK +15, OK +5
  Firewall off     +20 (on your active network profile)
  Downloads        WARNING +10 each (max 20), CAUTION +2 each (max 10)
  Startup          WARNING +8 each (max 16),  CAUTION +1 each (max 5)
  Open ports       WARNING +8 each (max 16),  CAUTION +1 each (max 6)
  Flagged IPs      +5 each (max 10)
Bands: LOW 0-19, MODERATE 20-49, HIGH 50-100.
This is a rough guide built from heuristic checks, not a guarantee of safety.
"""
from modules import ip_watch, reports
from modules.checks import error_message


def band(score):
    return "LOW" if score < 20 else "MODERATE" if score < 50 else "HIGH"


def _count(items, rating):
    return sum(1 for i in items if i.get("Rating") == rating)


def compute(wifi, files, startup, ports, ports_summary, flagged_ips, issues=None):
    """Keep findings, but withhold the overall rating if evidence is missing."""
    issues = dict(issues or {})
    parts = []

    def add(area, points, advice):
        if points > 0:
            parts.append({"Area": area, "Points": points, "Advice": advice})

    rating = wifi.get("Safety rating", "")
    if rating not in ("SAFE", "OK", "WEAK", "UNSAFE") and wifi.get("Status") != "Not connected to Wi-Fi":
        issues["Wi-Fi"] = wifi.get("Error", "Security type unavailable")
    for name, rows in (("Downloads", files), ("Startup", startup), ("Open ports", ports)):
        if rows is None:
            issues.setdefault(name, "No results available")
        elif any(row.get("Rating") not in ("SAFE", "WARNING", "CAUTION") for row in rows):
            issues.setdefault(name, "Pending or unverified items")
    files, startup, ports = files or [], startup or [], ports or []
    if flagged_ips is None:
        issues.setdefault("IP alerts", "IP history unavailable")
    wifi_advice = {
        "UNSAFE": "Avoid sensitive logins on this network or use a VPN; prefer a WPA2/WPA3 network.",
        "WEAK": "Ask for WPA2/WPA3 with AES encryption.",
        "OK": "WPA3 is stronger if your router supports it.",
    }
    add(f"Wi-Fi rated {rating}", {"UNSAFE": 25, "WEAK": 15, "OK": 5}.get(rating, 0), wifi_advice.get(rating, ""))

    firewall = ports_summary.get("Firewall")
    if firewall == "OFF":
        add("Windows Firewall is OFF on an active profile", 20, "Check the active profiles in option 10.")
    elif firewall != "ON":
        issues["Firewall"] = "Active firewall status unavailable"

    n = _count(files, "WARNING")
    add(f"{n} download(s) rated WARNING", min(20, n * 10), "Review the WARNING files in option 6 and delete any you do not trust.")
    n = _count(files, "CAUTION")
    add(f"{n} download(s) rated CAUTION", min(10, n * 2), "Check archives, scripts and unsigned files in option 6 before opening them.")

    n = _count(startup, "WARNING")
    add(f"{n} startup program(s) rated WARNING", min(16, n * 8), "Open option 9 and disable startup entries you do not recognize.")
    n = _count(startup, "CAUTION")
    add(f"{n} startup program(s) rated CAUTION", min(5, n * 1), "Open option 9; remove leftover entries for software you uninstalled.")

    n = _count(ports, "WARNING")
    add(f"{n} program(s) with WARNING open ports", min(16, n * 8), "Review listeners and firewall rules for these programs.")
    n = _count(ports, "CAUTION")
    add(f"{n} program(s) with CAUTION open ports", min(6, n * 1), "Open option 10 to review non-loopback listeners.")

    n = len(flagged_ips or [])
    add(f"{n} flagged IP address(es) not yet trusted", min(10, n * 5), "Run option 8 to review new or changed connections.")

    parts.sort(key=lambda p: p["Points"], reverse=True)
    if issues:
        return {"score": None, "band": "INCOMPLETE", "breakdown": parts, "issues": issues}
    score = min(100, sum(p["Points"] for p in parts))
    return {"score": score, "band": band(score), "breakdown": parts}


def run():
    """Run the needed checks and compute the score (used by menu option 11)."""
    features = ("wifi_safety", "file_monitor", "startup_check", "open_ports", "connections")
    return from_results({name: reports.collect(name) for name in features})


def from_results(res):
    """Compute from the results 'Run all' already collected, keyed by feature name."""
    issues = {}
    for name, label in (("file_monitor", "Downloads"), ("startup_check", "Startup"), ("open_ports", "Open ports")):
        data = res.get(name, {})
        problem = data.get("Error") or data.get("summary", {}).get("Incomplete")
        if problem:
            issues[label] = problem
    connections = res.get("connections", {})
    flagged = None
    if "internet" not in connections:
        issues["IP alerts"] = connections.get("Error", "Active connections unavailable")
    else:
        try:
            flagged = ip_watch.assess(connections["internet"])
        except Exception as exc:
            issues["IP alerts"] = error_message(exc)
    return compute(
        res.get("wifi_safety", {}),
        res.get("file_monitor", {}).get("files"),
        res.get("startup_check", {}).get("entries"),
        res.get("open_ports", {}).get("ports"),
        res.get("open_ports", {}).get("summary", {}),
        flagged,
        issues,
    )
