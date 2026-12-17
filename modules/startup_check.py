"""Startup programs check.

Lists programs that start automatically when you log in, from:
  - Windows startup registry keys (current user + all users)
  - Startup folders
  - Scheduled tasks that run at logon (non-Windows ones)
and rates each SAFE / CAUTION / WARNING / UNKNOWN using its digital signature, location
and command line. Heuristic check - not an antivirus scan.
"""
import os
import re
import shutil
import winreg

from modules import file_monitor
from modules.checks import error_message, powershell_json

RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_ONCE = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
REG_KEYS = [
    (winreg.HKEY_CURRENT_USER, RUN, "Registry (current user)"),
    (winreg.HKEY_CURRENT_USER, RUN_ONCE, "Registry RunOnce (current user)"),
    (winreg.HKEY_LOCAL_MACHINE, RUN, "Registry (all users)"),
    (winreg.HKEY_LOCAL_MACHINE, RUN_ONCE, "Registry RunOnce (all users)"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Registry 32-bit (all users)"),
]
BINARIES = {".exe", ".dll", ".scr", ".com"}
SCRIPTS = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta"}
BAD_ARGS = re.compile(
    r"-enc\b|-encodedcommand|-w(indowstyle)?\s+hidden|frombase64string|downloadstring|invoke-expression|\biex\b|mshta|bitsadmin",
    re.I,
)
URL_ARGS = re.compile(r"https?://", re.I)
BAD_LOCATIONS = ("\\temp\\", "\\downloads\\", "\\users\\public\\", "\\$recycle.bin\\")


def _ps_list(paths, body):
    """Run `body` (PowerShell, uses $_ as each path) over paths; return parsed JSON list."""
    if not paths:
        return []
    script = "$r = @($p | ForEach-Object { %s }); ConvertTo-Json -InputObject $r -Compress" % body
    return powershell_json(script, paths=paths)


def registry_entries():
    found = []
    for hive, path, label in REG_KEYS:
        try:
            key = winreg.OpenKey(hive, path)
        except FileNotFoundError:
            continue
        with key:
            for i in range(winreg.QueryInfoKey(key)[1]):
                name, value, _ = winreg.EnumValue(key, i)
                found.append({"Name": name, "Source": label, "Command": str(value)})
    return found


def folder_entries():
    found = []
    folders = [
        (os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"), "Startup folder (current user)"),
        (os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp"), "Startup folder (all users)"),
    ]
    for folder, label in folders:
        try:
            names = os.listdir(folder)
        except FileNotFoundError:
            continue
        for fn in names:
            if fn.lower() != "desktop.ini":
                found.append({"Name": os.path.splitext(fn)[0], "Source": label, "Command": os.path.join(folder, fn)})
    return found


def task_entries():
    script = (
        "$t = Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\Windows\\*' "
        "-and ($_.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }) }; "
        "$r = @($t | ForEach-Object { $a = $_.Actions | Select-Object -First 1; "
        "[pscustomobject]@{Name=$_.TaskName; Command=(('' + $a.Execute + ' ' + $a.Arguments).Trim())} }); "
        "ConvertTo-Json -InputObject $r -Compress"
    )
    data = powershell_json(script)
    return [{"Name": d["Name"], "Source": "Scheduled task (at logon)", "Command": d["Command"]} for d in data if d.get("Command")]


def split_command(cmd):
    """Split a startup command into (target path, arguments)."""
    cmd = re.sub(r'^"+', '"', os.path.expandvars(cmd.strip()))  # some tasks have doubled opening quotes
    m = re.match(r'"([^"]+)"\s*(.*)', cmd)
    if m:
        return m.group(1), m.group(2)
    m = re.match(r"(.+?\.(?:exe|bat|cmd|com|scr|lnk|vbs|vbe|js|jse|wsf|hta|ps1|msi|dll))(?=\s|$)\s*(.*)", cmd, re.I)
    if m:
        return m.group(1).strip('"'), m.group(2)
    parts = cmd.split(" ", 1)
    return parts[0].strip('"'), parts[1] if len(parts) > 1 else ""


def rate(target, args, exists, sig):
    level, reasons = 0, []

    def bump(l, why):
        nonlocal level
        level = max(level, l)
        reasons.append(why)

    ext = os.path.splitext(target)[1].lower()
    low = target.lower()
    if ext == ".lnk":
        return "UNKNOWN", ["Could not resolve the shortcut target"]
    if not exists:
        bump(1, "Target file not found (leftover or broken entry)")
    if any(b in low for b in BAD_LOCATIONS):
        bump(2, "Runs from a Temp / Downloads / Public folder - unusual for legitimate startup programs")
    if BAD_ARGS.search(args):
        bump(2, "Suspicious command line (encoded, hidden or download-and-run commands)")
    status = (sig or {}).get("Status", "Unknown")
    if not BAD_ARGS.search(args) and URL_ARGS.search(args) and not (exists and ext in BINARIES and status == "Valid"):
        bump(1, "Command line contains a web address")
    if exists and ext in BINARIES:
        if status == "Valid":
            m = re.search(r"CN=([^,]+)", (sig or {}).get("Signer") or "")
            reasons.append("Signed by " + (m.group(1).strip('"') if m else "a trusted publisher"))
        elif status == "NotSigned":
            bump(2, "Program is NOT digitally signed - publisher unknown")
        elif file_monitor.unverified(sig):
            bump(1, "Could not verify signature")
        else:
            bump(2, f"Signature problem ({status}) - file may be tampered with")
    elif exists and ext in SCRIPTS:
        bump(1, "Script runs at startup - make sure you know what it does")
    return ["SAFE", "CAUTION", "WARNING"][level], reasons


def scan(issues=None):
    entries = []
    for name, collect in (("Registry", registry_entries), ("Startup folders", folder_entries), ("Logon tasks", task_entries)):
        try:
            entries.extend(collect())
        except Exception as exc:
            if issues is None:
                raise
            issues.append(f"{name}: {error_message(exc)}")
    # A Startup folder entry is already a path, even if its filename contains spaces or ".exe".
    commands = [
        (e["Command"], "") if e["Source"].startswith("Startup folder") else split_command(e["Command"])
        for e in entries
    ]
    lnks = [path for path, _ in commands if path.lower().endswith(".lnk")]
    try:
        resolved = {r["Path"]: r for r in _ps_list(
            lnks, "try { $s = (New-Object -ComObject WScript.Shell).CreateShortcut($_); "
            "[pscustomobject]@{Path=$_; Target=$s.TargetPath; Args=$s.Arguments} } catch { }",
        )}
    except Exception as exc:
        if issues is not None:
            issues.append(f"Shortcuts: {error_message(exc)}")
        resolved = {}
    prepared = []
    for e, (target, args) in zip(entries, commands):
        shortcut = target.lower().endswith(".lnk")
        link = resolved.get(target)
        if link and (link.get("Target") or "").strip():
            target = link["Target"]
            args = ((link.get("Args") or "") + " " + args).strip()
        full = target if os.path.isabs(target) else (shutil.which(target) or target)
        prepared.append((e, full, args, os.path.exists(full), shortcut))
    sig_paths = sorted({p for _, p, _, ok, _ in prepared if ok and os.path.splitext(p)[1].lower() in BINARIES})
    sigs = file_monitor.check_signatures(sig_paths)
    if issues is not None and any(file_monitor.unverified(sigs.get(path)) for path in sig_paths):
        issues.append("Some startup signatures could not be verified")
    results = []
    for e, full, args, ok, shortcut in prepared:
        rating, reasons = rate(full, args, ok, sigs.get(full))
        if shortcut and not ok and rating != "WARNING":
            rating = "UNKNOWN"
        results.append(
            {
                "Name": e["Name"],
                "Source": e["Source"],
                "Target": full,
                "Rating": rating,
                "Reasons": reasons,
            }
        )
    order = {"WARNING": 0, "CAUTION": 1, "UNKNOWN": 2, "SAFE": 3}
    results.sort(key=lambda r: (order[r["Rating"]], r["Name"].lower()))
    return results


def report():
    issues = []
    results = scan(issues)
    summary = {
        "Startup entries found": len(results),
        "WARNING": sum(r["Rating"] == "WARNING" for r in results),
        "CAUTION": sum(r["Rating"] == "CAUTION" for r in results),
        "UNKNOWN": sum(r["Rating"] == "UNKNOWN" for r in results),
        "SAFE": sum(r["Rating"] == "SAFE" for r in results),
    }
    if issues:
        summary["Incomplete"] = ". ".join(issues)
    return summary, results
