"""Downloaded file monitor (last N days of the Downloads folder).

For each file it collects: size, type, modified time, SHA-256, download source
(Windows 'Zone.Identifier' stream) and Authenticode signature (for executables),
then gives a rating with reasons. Unfinished downloads stay PENDING.
This is a heuristic check, NOT an antivirus scan.
"""
import hashlib
import os
import re
import time
import winreg
from datetime import datetime
from urllib.parse import urlparse

from modules.checks import CheckError, powershell_json
from modules.logger import source_origin
from modules.settings import SETTINGS

EXECUTABLE = {".exe", ".msi", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys"}
SCRIPTS = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".reg", ".lnk", ".jar", ".apk"}
ARCHIVES = {".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".gz", ".tar"}
MACRO_DOCS = {".docm", ".xlsm", ".pptm", ".xlsb"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4"}
IN_PROGRESS = {".crdownload", ".part", ".download", ".opdownload", ".tmp"}
MAX_HASH_BYTES = 300 * 1024 * 1024  # skip hashing files larger than 300 MB


def downloads_folder():
    """Real Downloads path (handles OneDrive/redirected folders)."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
        ) as key:
            value, _ = winreg.QueryValueEx(key, "{374DE290-123F-4565-9164-39C4925E467B}")
        return os.path.expandvars(value)
    except FileNotFoundError:
        return os.path.join(os.path.expanduser("~"), "Downloads")


def sha256(path, size):
    if size > MAX_HASH_BYTES:
        return "skipped (file too large)"
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "unreadable"


def read_source(path):
    """Read the 'Mark of the Web' stream: where the file was downloaded from."""
    try:
        with open(path + ":Zone.Identifier", "r", errors="replace") as f:
            text = f.read()
    except OSError:
        return None, None
    zone = re.search(r"ZoneId=(\d)", text)
    host = re.search(r"HostUrl=(.+)", text)
    return (zone.group(1) if zone else None), (host.group(1).strip() if host else None)


def check_signatures(paths):
    """Authenticode status for many files in a single PowerShell call."""
    if not paths:
        return {}
    script = (
        "$r = @($p | ForEach-Object { $path = $_; try { $s = Get-AuthenticodeSignature -LiteralPath $path; "
        "[pscustomobject]@{Path=$path; Status=$s.Status.ToString(); Signer=$s.SignerCertificate.Subject} "
        "} catch { [pscustomobject]@{Path=$path; Status='Unknown'; Signer=$null} } }); "
        "ConvertTo-Json -InputObject $r -Compress"
    )
    return {r["Path"]: r for r in powershell_json(script, paths=paths)}


def unverified(sig):
    return (sig or {}).get("Status") in (None, "Unknown", "UnknownError")


def rate(name, ext, sig, zone, host):
    """Return (rating, [reasons])."""
    if ext.lower() in IN_PROGRESS:
        return "PENDING", ["Download incomplete. Check again after it finishes."]
    level, reasons = 0, []  # 0 SAFE, 1 CAUTION, 2 WARNING

    def bump(l, why):
        nonlocal level
        level = max(level, l)
        reasons.append(why)

    stem_ext = os.path.splitext(os.path.splitext(name)[0])[1].lower()
    if (ext in EXECUTABLE | SCRIPTS) and stem_ext in DOC_EXT:
        bump(2, f"Double extension disguise ('{stem_ext}{ext}') - looks like a document but runs as a program")
    if ext in EXECUTABLE:
        status = (sig or {}).get("Status", "Unknown")
        if status == "Valid":
            signer = re.search(r"CN=([^,]+)", (sig or {}).get("Signer") or "")
            reasons.append("Signed by " + (signer.group(1).strip('"') if signer else "a trusted publisher"))
        elif status == "NotSigned":
            bump(2, "Executable is NOT digitally signed - publisher unknown")
        elif unverified(sig):
            bump(1, "Could not verify signature")
        else:
            bump(2, f"Signature problem ({status}) - file may be tampered with")
    elif ext in SCRIPTS:
        bump(1, "Script / shortcut file type can run commands - only open if you trust the source")
    elif ext in MACRO_DOCS:
        bump(1, "Macro-enabled document - macros can run malicious code")
    elif ext in ARCHIVES:
        bump(1, "Archive - check contents before opening anything inside")

    if host:
        netloc = urlparse(source_origin(host)).hostname or ""
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", netloc):
            bump(1 if level < 2 else 2, f"Downloaded from a raw IP address ({netloc}), not a named website")
    elif zone is None and ext in EXECUTABLE | SCRIPTS | ARCHIVES | MACRO_DOCS:
        reasons.append("No download-source record (copied from elsewhere, USB or source was stripped)")

    return ["SAFE", "CAUTION", "WARNING"][level], reasons


def scan(days=SETTINGS["download_days"]):
    folder = downloads_folder()
    cutoff = time.time() - days * 86400
    files = []
    if not os.path.isdir(folder):
        raise CheckError("Downloads folder unavailable")
    for entry in os.scandir(folder):
        if entry.is_file() and entry.stat().st_mtime >= cutoff:
            files.append(entry)
    sigs = check_signatures([e.path for e in files if os.path.splitext(e.name)[1].lower() in EXECUTABLE])
    results = []
    for e in files:
        st = e.stat()
        ext = os.path.splitext(e.name)[1].lower()
        zone, host = read_source(e.path)
        rating, reasons = rate(e.name, ext, sigs.get(e.path), zone, host)
        digest = "pending" if rating == "PENDING" else sha256(e.path, st.st_size)
        incomplete = digest == "unreadable" or (ext in EXECUTABLE and unverified(sigs.get(e.path)))
        if digest == "unreadable":
            reasons.append("File could not be read")
            if rating == "SAFE":
                rating = "UNKNOWN"
        results.append(
            {
                "File": e.name,
                "Size (KB)": round(st.st_size / 1024, 1),
                "Type": ext or "(none)",
                "Modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                "Source": source_origin(host or ""),
                "SHA256": digest,
                "Incomplete": incomplete,
                "Rating": rating,
                "Reasons": reasons,
            }
        )
    order = {"WARNING": 0, "CAUTION": 1, "UNKNOWN": 2, "PENDING": 3, "SAFE": 4}
    results.sort(key=lambda r: (order[r["Rating"]], r["Modified"]), reverse=False)
    return folder, results


def report(days=SETTINGS["download_days"]):
    folder, results = scan(days)
    summary = {
        "Folder scanned": folder,
        "Files in last %d days" % days: len(results),
        "WARNING": sum(r["Rating"] == "WARNING" for r in results),
        "CAUTION": sum(r["Rating"] == "CAUTION" for r in results),
        "UNKNOWN": sum(r["Rating"] == "UNKNOWN" for r in results),
        "PENDING": sum(r["Rating"] == "PENDING" for r in results),
        "SAFE": sum(r["Rating"] == "SAFE" for r in results),
    }
    if any(r["Incomplete"] for r in results):
        summary["Incomplete"] = "Some files or signatures could not be checked"
    return summary, results
