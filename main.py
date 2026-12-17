"""Simple Security System - command line menu."""
import json
import os

from modules import file_finder, ip_watch, logger, log_viewer, reports, risk_score
from modules.checks import error_message
from modules.colors import c, cprint, level_color, BOLD, GREEN, PURPLE
from modules.settings import SETTINGS


def version_label():
    """Version text from version.json next to this file (empty if the file is missing)."""
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "version.json")
        with open(path, "r", encoding="utf-8") as f:
            v = json.load(f)
        return f" v{v['version']} (updated {v['updated']})"
    except (OSError, ValueError, KeyError):
        return ""


def show_banner():
    """Small hexagon logo with the name and version, shown once when the program starts."""
    def purple(s):
        return c(s, PURPLE)

    rows = [
        (purple("    _______   "), ""),
        (purple("   /       \\  "), c("Simple Security System", BOLD)),
        (purple("  /   ") + c("SSS", BOLD, GREEN) + purple("   \\ "), version_label().strip()),
        (purple("  \\         / "), "Network, downloads and startup checks"),
        (purple("   \\_______/  "), ""),
    ]
    cprint("")
    for logo, text in rows:
        cprint(f"{logo}   {text}".rstrip())


def show(title, data):
    cprint(f"\n=== {title} ===")
    for k, v in data.items():
        cprint(f"  {k:<26}: {v}")


def show_connections(external):
    groups = {}
    for c in external:
        key = (c["Remote IP"], c["Port"], c["Process"])
        groups[key] = groups.get(key, 0) + 1
    cprint(f"\n  {'Remote IP':<40}{'Port':<8}{'Process':<28}Count")
    for (ip, port, proc), n in groups.items():
        cprint(f"  {ip:<40}{port:<8}{proc:<28}{n}")


def show_apps(apps):
    cprint(f"\n  {'Last run':<18}{'Runs':<7}App")
    for a in apps:
        cprint(f"  {a['Last run']:<18}{a['Total runs']:<7}{a['App']}")


def show_files(results):
    flagged = [r for r in results if r["Rating"] != "SAFE"]
    if flagged:
        cprint("\n  !! FILES NEEDING ATTENTION !!")
        for r in flagged:
            cprint(f"\n  [{r['Rating']}] {r['File']}  ({r['Size (KB)']} KB, {r['Modified']})")
            cprint(f"      Source : {r['Source']}")
            for why in r["Reasons"]:
                cprint(f"      - {why}")
    safe = [r for r in results if r["Rating"] == "SAFE"]
    if safe:
        cprint(f"\n  Safe-looking files ({len(safe)}):")
        for r in safe:
            cprint(f"  [SAFE] {r['File']}  ({r['Size (KB)']} KB, {r['Modified']})")
            for why in r["Reasons"]:
                if why.startswith("Signed by"):
                    cprint(f"         {why}")
            cprint(f"         SHA256: {r['SHA256']}")
    cprint("\n  Note: this is a heuristic check, not an antivirus scan.")


def do_find():
    name = input("  File name (part of the name is OK): ").strip()
    if not name:
        cprint("  No name entered.")
        return
    ext = input("  File extension / type (e.g. pdf, docx; blank = any): ").strip()
    cprint("  Searching all drives, please wait...")
    matches = file_finder.find(name, ext)
    cprint(f"\n=== Found {len(matches)} file(s) ===")
    for m in matches[: file_finder.MAX_RESULTS]:
        cprint(f"  {m['Location']}")
        cprint(f"      {m['Size (KB)']} KB, modified {m['Modified']}")
    if len(matches) > file_finder.MAX_RESULTS:
        cprint(f"\n  Showing newest {file_finder.MAX_RESULTS} of {len(matches)}. Use a more specific name.")
    if not matches:
        cprint("  Nothing found. Check the spelling, or try a shorter part of the name.")


def print_alerts(alerts):
    for a in alerts:
        cprint(f"\n  [{a['Level']}] Connection alert: {a['IP']}")
        cprint(f"      Ports   : {', '.join(a['Ports'])}")
        cprint(f"      Programs: {', '.join(a['Programs'])}")
        cprint(f"      Owner   : {a['Owner']}")
        for why in a["Reasons"]:
            cprint(f"      - {why}")


def ip_watch_once():
    alerts, baseline, total = ip_watch.scan()
    if baseline:
        cprint(f"\n  First run: saved {total} current IP addresses as your baseline.")
        cprint("  New addresses, programs and ports will be reported.")
        return
    cprint(f"\n=== IP alerts === ({total} known IPs)")
    if alerts:
        print_alerts(alerts)
        save_result("ip_watch", alerts)
        cprint("\n  A new IP is a reason to look, not proof of a problem.")
    else:
        cprint("  No new or changed connections to report.")


def ip_watch_live(interval=SETTINGS["scan_interval_seconds"]):
    from datetime import datetime
    import time

    cprint(f"\n  Live mode: checking every {interval}s. Press Ctrl+C to stop.")
    shown = set()
    try:
        while True:
            alerts, baseline, total = ip_watch.scan()
            stamp = datetime.now().strftime("%H:%M:%S")
            if baseline:
                cprint(f"  [{stamp}] Baseline saved ({total} IPs). Watching for new ones...")
            else:
                fresh = []
                for a in alerts:
                    key = (a["IP"], a["Level"], tuple(a["Ports"]), tuple(a["Programs"]))
                    if key not in shown:
                        fresh.append(a)
                        shown.add(key)
                if fresh:
                    cprint(f"\n  [{stamp}] {len(fresh)} new alert(s):")
                    print_alerts(fresh)
                    save_result("ip_watch", fresh)
                else:
                    cprint(f"  [{stamp}] No new alerts ({total} IPs known)")
            time.sleep(interval)
    except KeyboardInterrupt:
        cprint("\n  Live mode stopped.")


def do_ip_watch():
    while True:
        cprint("\n  -- IP alerts --")
        cprint("  1) Scan once")
        cprint(f"  2) Live mode (every {SETTINGS['scan_interval_seconds']} seconds)")
        cprint("  3) Trust a flagged IP")
        cprint("  0) Back")
        c = input("  Choose: ").strip()
        if c == "1":
            ip_watch_once()
        elif c == "2":
            ip_watch_live()
        elif c == "3":
            flagged = ip_watch.flagged_ips()
            if not flagged:
                cprint("  No flagged IPs waiting for approval.")
                continue
            cprint("  Flagged IPs: " + ", ".join(flagged))
            ip = input("  IP to trust: ").strip()
            cprint("  Trusted." if ip_watch.trust(ip) else "  That IP is not flagged.")
        elif c == "0":
            break
        else:
            cprint("  Invalid choice.")


def print_rated(items, label, detail_lines):
    """Print WARNING/CAUTION items in detail, then SAFE ones in one short line each."""
    flagged = [r for r in items if r["Rating"] != "SAFE"]
    safe = [r for r in items if r["Rating"] == "SAFE"]
    if flagged:
        cprint("\n  !! NEEDING ATTENTION !!")
        for r in flagged:
            cprint(f"\n  [{r['Rating']}] {label(r)}")
            for line in detail_lines(r):
                cprint(f"      {line}")
            for why in r["Reasons"]:
                cprint(f"      - {why}")
    if safe:
        cprint(f"\n  Safe-looking ({len(safe)}):")
        for r in safe:
            cprint(f"  [SAFE] {label(r)}")


def show_startup(items):
    print_rated(items, lambda r: r["Name"], lambda r: [f"Source : {r['Source']}", f"Runs   : {r['Target']}"])
    cprint("\n  Note: this is a heuristic check, not an antivirus scan.")


def show_ports(items):
    print_rated(
        items,
        lambda r: f"{r['Process']}  ({r['Binding']})  port{'s' if len(r['Ports']) > 1 else ''} "
        + ", ".join(map(str, r["Ports"][:6]))
        + (f" +{len(r['Ports']) - 6} more" if len(r["Ports"]) > 6 else ""),
        lambda r: [f"Program: {r['Path']}"],
    )
    cprint("\n  Note: shows what your laptop is listening on; it does not scan from outside.")


def show_risk(r):
    score, band = r["score"], r["band"]
    col = level_color(band)
    cprint("\n=== Risk score ===")
    if score is None:
        cprint("  [INCOMPLETE] Overall risk could not be determined.")
        for area, problem in r["issues"].items():
            cprint(f"    {area}: {problem}")
    else:
        filled = round(score / 5)
        cprint(f"  Score : {c(str(score), BOLD, col)} / 100   {c('[' + band + ']', BOLD, col)}")
        cprint("  " + c("[" + "#" * filled + "-" * (20 - filled) + "]", col))
    if r["breakdown"]:
        cprint("\n  Findings:")
        for p in r["breakdown"]:
            cprint(f"    +{p['Points']:<3}{p['Area']}")
            if p["Advice"]:
                cprint(f"        Tip: {p['Advice']}")
    elif score is not None:
        cprint("  Nothing raised the score. No risks found by these checks.")
    if score is not None:
        cprint("\n  Scale: LOW 0-19, MODERATE 20-49, HIGH 50-100. A rough guide, not a guarantee of safety.")


def do_risk():
    cprint("\n  Running the checks for the risk score (this can take a little while)...")
    r = risk_score.run()
    show_risk(r)
    return "risk_score", r


def page_lines(lines, size=40):
    """Show long text a page at a time."""
    for i in range(0, len(lines), size):
        for line in lines[i : i + size]:
            cprint("  " + line)
        if i + size < len(lines):
            try:
                if input(f"  -- {len(lines) - i - size} more lines. Enter = more, q = stop -- ").strip().lower() == "q":
                    return
            except EOFError:
                return


def do_logs():
    logs = log_viewer.list_logs()
    if not logs:
        cprint("\n  No logs yet. Run option 13 (Run all and save to log) first.")
        return
    cprint("\n=== Log viewer ===")
    for i, (date, _, n) in enumerate(logs, 1):
        cprint(f"  {i}) {date}   {n} entries")
    pick = input("  Pick a log (Enter = newest, 0 = back): ").strip()
    if pick == "0":
        return
    try:
        date, path, _ = logs[int(pick) - 1] if pick else logs[0]
    except (ValueError, IndexError):
        cprint("  Invalid choice.")
        return
    entries = log_viewer.load(path)
    shown = entries
    while True:
        cprint(f"\n=== Log {date} ({len(shown)} of {len(entries)} entries) ===")
        for i, e in enumerate(shown, 1):
            t = str(e.get("time", ""))[11:19]
            name = log_viewer.NAMES.get(e.get("feature"), e.get("feature"))
            cprint(f"  {i:>2})  {t}  {name:<19} {log_viewer.summarize(e)}")
        cmd = input("\n  Entry number to open, f = filter by feature, a = show all, 0 = back: ").strip().lower()
        if cmd == "0":
            return
        if cmd == "a":
            shown = entries
        elif cmd == "f":
            feats = log_viewer.features_in(entries)
            for i, f in enumerate(feats, 1):
                cprint(f"  {i}) {log_viewer.NAMES.get(f, f)}")
            sel = input("  Feature number: ").strip()
            if sel.isdigit() and 1 <= int(sel) <= len(feats):
                shown = [e for e in entries if e.get("feature") == feats[int(sel) - 1]]
            else:
                cprint("  Invalid choice.")
        elif cmd.isdigit() and 1 <= int(cmd) <= len(shown):
            cprint("")
            page_lines(log_viewer.full_text(shown[int(cmd) - 1]))
        else:
            cprint("  Invalid choice.")


MENU = {
    "1": "network", "2": "ip_details", "3": "connections", "4": "wifi_safety", "5": "recent_apps",
    "6": "file_monitor", "9": "startup_check", "10": "open_ports",
}

DETAILS = {
    "connections": show_connections, "recent_apps": show_apps, "file_monitor": show_files,
    "startup_check": show_startup, "open_ports": show_ports,
}


def run_check(feature):
    data = reports.collect(feature)
    title = log_viewer.NAMES[feature]
    try:
        show(title, data.get("summary", data))
        if feature in DETAILS and "Error" not in data:
            rows = reports.REPORTS[feature][1]
            DETAILS[feature](data[rows])
    except Exception as exc:
        cprint(f"  Could not display {title}: {error_message(exc)}")
    return data


def save_result(feature, data):
    try:
        return logger.save(feature, data)
    except Exception as exc:
        cprint(f"  Could not save {log_viewer.NAMES[feature]}: {error_message(exc)}")
        return None


def run_all():
    results = {}
    saved = 0
    for feature in MENU.values():
        data = run_check(feature)
        results[feature] = data
        if save_result(feature, data):
            saved += 1
    risk = risk_score.from_results(results)
    show_risk(risk)
    path = save_result("risk_score", risk)
    if path:
        saved += 1
    cprint(f"\nSaved {saved}/{len(results) + 1} log entries" + (f" to {path}" if path else ""))


def main():
    show_banner()
    actions = {"7": do_find, "8": do_ip_watch, "11": do_risk, "12": do_logs, "13": run_all}
    while True:
        cprint(f"\n--- Simple Security System{version_label()} ---")
        cprint("1) Current network info")
        cprint("2) My public IP details")
        cprint("3) Active connections / IPs seen")
        cprint("4) Wi-Fi safety check")
        cprint("5) Apps opened in last 24 hours")
        cprint(f"6) Downloaded files check (last {SETTINGS['download_days']} days)")
        cprint("7) Find a file location (by name and type)")
        cprint("8) IP alerts (new and changed connections)")
        cprint("9) Startup programs check")
        cprint("10) Open ports check")
        cprint("11) Risk score (overall)")
        cprint("12) Log viewer (past scans)")
        cprint("13) Run all and save to log")
        cprint("0) Exit")
        choice = input("Choose: ").strip()
        if choice == "0":
            break
        try:
            if choice in MENU:
                run_check(MENU[choice])
            elif choice in actions:
                actions[choice]()
            else:
                cprint("Invalid choice.")
        except Exception as exc:
            cprint(f"  Unable to complete option {choice}: {error_message(exc)}")


if __name__ == "__main__":
    main()
