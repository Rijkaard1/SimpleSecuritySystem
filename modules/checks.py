"""Common failure handling for independent checks and Windows commands."""
import json
import subprocess


class CheckError(Exception):
    """A diagnostic safe to display and save, without raw command lines or output."""


def error_message(exc):
    if isinstance(exc, CheckError):
        return str(exc)
    if isinstance(exc, PermissionError):
        return "Access denied"
    if isinstance(exc, subprocess.TimeoutExpired):
        return "Windows command timed out"
    if isinstance(exc, subprocess.CalledProcessError):
        return f"Windows command failed (exit {exc.returncode})"
    return f"Check failed ({type(exc).__name__})"


def run(cmd, timeout=30, **kwargs):
    result = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, **kwargs)
    result.check_returncode()
    if not result.stdout.strip():
        raise CheckError(f"{cmd[0]} returned no data")
    return result.stdout


def powershell_json(script, *, paths=None, timeout=120):
    """Pass filenames as JSON data over stdin. Scripts must return a JSON array."""
    prefix = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "
    if paths is not None:
        prefix += "$p = [Console]::In.ReadToEnd() | ConvertFrom-Json; "
    output = run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", prefix + script],
        input=json.dumps(paths) if paths is not None else None, encoding="utf-8", timeout=timeout,
    )
    rows = json.loads(output)
    if not isinstance(rows, list):
        raise CheckError("Unexpected PowerShell response")
    return rows
