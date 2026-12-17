"""TCP listeners and firewall profiles. Binding does not establish reachability.
"""
from modules import connections, file_monitor
from modules.checks import error_message, powershell_json

HIGH_RISK = {
    21: "FTP", 23: "Telnet", 3389: "Remote Desktop", 5900: "VNC", 5985: "Windows Remote Management",
    3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis",
}
MEDIUM_RISK = {22: "SSH", 135: "Windows RPC", 139: "NetBIOS file sharing", 445: "SMB file sharing"}
WINDOWS_PROCS = {"system", "svchost.exe", "lsass.exe", "wininit.exe", "services.exe", "spoolsv.exe"}


def firewall_status():
    """Read effective firewall state for every active profile, including VPNs."""
    script = (
        "$active = @(Get-NetConnectionProfile | ForEach-Object { "
        "$_.NetworkCategory.ToString() -replace 'DomainAuthenticated','Domain' }); "
        "$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore); "
        "$r = @($active | Sort-Object -Unique | ForEach-Object { $name = $_; "
        "$fw = $profiles | Where-Object { $_.Name -eq $name }; "
        "[pscustomobject]@{Name=$name; Enabled=[string]$fw.Enabled} }); "
        "ConvertTo-Json -InputObject $r -Compress"
    )
    rows = powershell_json(script, timeout=30)
    return {r["Name"]: {"True": "ON", "False": "OFF"}.get(r["Enabled"], "UNKNOWN") for r in rows}


def _process_paths():
    script = (
        "ConvertTo-Json -InputObject @(Get-Process | Where-Object { $_.Path } | Select-Object Id, Path) -Compress"
    )
    return {str(p["Id"]): p["Path"] for p in powershell_json(script, timeout=60)}


def listeners():
    names = connections._process_names()
    found = {}
    for _, local, _, _, pid in connections.tcp_rows("LISTENING"):
        addr, _, port = local.rpartition(":")
        key = (int(port), pid)
        e = found.setdefault(key, {"Port": int(port), "PID": pid, "Process": names.get(pid, f"PID {pid}"), "Addrs": set()})
        e["Addrs"].add(addr)
    return list(found.values())


def scan():
    items = listeners()
    paths, sigs, states, issues = {}, {}, {}, []
    try:
        states = firewall_status()
    except Exception as exc:
        issues.append(f"Firewall: {error_message(exc)}")
    try:
        paths = _process_paths()
        targets = sorted({paths[i["PID"]] for i in items if i["PID"] in paths})
        sigs = file_monitor.check_signatures(targets)
        if any(file_monitor.unverified(sigs.get(p)) for p in targets):
            issues.append("Some listener signatures could not be verified")
    except Exception as exc:
        issues.append(f"Listener details: {error_message(exc)}")
    fw_off = "OFF" in states.values()

    results = []
    for i in items:
        local_only = all(connections.address(addr).is_loopback for addr in i["Addrs"])
        path = paths.get(i["PID"])
        sig = sigs.get(path) if path else None
        status = (sig or {}).get("Status")
        signer = (sig or {}).get("Signer") or ""
        is_windows = i["Process"].lower() in WINDOWS_PROCS or "microsoft" in signer.lower()
        level, reasons = 0, []

        def bump(l, why):
            nonlocal level
            level = max(level, l)
            reasons.append(why)

        if local_only:
            reasons.append("Bound only to loopback addresses")
        else:
            if i["Port"] in HIGH_RISK:
                bump(2, f"Listening on a port commonly used by {HIGH_RISK[i['Port']]} outside loopback")
            elif i["Port"] in MEDIUM_RISK:
                bump(1, f"Listening on a port commonly used by {MEDIUM_RISK[i['Port']]} outside loopback")
            elif is_windows:
                reasons.append("Likely Windows service listening outside loopback")
            else:
                bump(1, "Listening outside loopback. Remote access is unverified.")
            if status == "NotSigned":
                bump(2, "Listening program is NOT digitally signed")
            elif status and status not in ("Valid", "Unknown", "NotSigned"):
                bump(2, f"Listening program has a signature problem ({status})")
            if level >= 1 and fw_off:
                bump(2, "Windows Firewall is OFF on at least one active profile")
        results.append(
            {
                "Ports": [i["Port"]],
                "Process": i["Process"],
                "Binding": "loopback only" if local_only else "non-loopback",
                "Remote access": "local only" if local_only else "unverified",
                "Path": path or "unknown (needs admin to read)",
                "Rating": ["SAFE", "CAUTION", "WARNING"][level],
                "Reasons": reasons,
            }
        )
    # merge rows of the same program with identical findings (e.g. one app with 15 ports)
    merged = {}
    for r in results:
        key = (r["Process"], r["Path"], r["Binding"], r["Rating"], tuple(r["Reasons"]))
        if key in merged:
            merged[key]["Ports"] += r["Ports"]
        else:
            merged[key] = r
    results = list(merged.values())
    for r in results:
        r["Ports"].sort()
    order = {"WARNING": 0, "CAUTION": 1, "SAFE": 2}
    results.sort(key=lambda r: (order[r["Rating"]], r["Ports"][0]))
    return results, states, issues


def report():
    results, states, issues = scan()
    fw = ", ".join(f"{k} {v}" for k, v in states.items()) or "unknown"
    firewall = "UNKNOWN"
    if "OFF" in states.values():
        firewall = "OFF"
    elif states and all(state == "ON" for state in states.values()):
        firewall = "ON"
    summary = {
        "Active firewall profiles": fw,
        "Firewall": firewall,
        "Listening TCP ports": sum(len(r["Ports"]) for r in results),
        "Non-loopback listeners": sum(len(r["Ports"]) for r in results if r["Binding"] == "non-loopback"),
        "Remote access": "Unverified. Individual firewall rules and network paths were not tested.",
        "WARNING (programs)": sum(r["Rating"] == "WARNING" for r in results),
        "CAUTION (programs)": sum(r["Rating"] == "CAUTION" for r in results),
    }
    if not states or "UNKNOWN" in states.values():
        issues.append("Unknown firewall profile state")
    if issues:
        summary["Incomplete"] = ". ".join(issues)
    return summary, results
