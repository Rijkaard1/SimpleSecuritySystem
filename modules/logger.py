"""Minimize sensitive data before saving each scan to a dated local log."""
import json
import os
from datetime import datetime
from urllib.parse import urlsplit

LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")


def source_origin(value):
    """Keep only the scheme and host. Credentials, paths and queries may contain secrets."""
    try:
        parts = urlsplit(value)
        host = parts.hostname
        if parts.scheme in ("http", "https", "ftp") and host and not any(c.isspace() for c in host):
            return f"{parts.scheme}://[{host}]" if ":" in host else f"{parts.scheme}://{host}"
    except ValueError:
        pass
    return "unknown"


def _for_log(feature, data):
    if feature == "file_monitor" and "files" in data:
        files = [dict(row, Source=source_origin(row.get("Source", ""))) for row in data["files"]]
        return dict(data, files=files)
    if feature == "startup_check" and "entries" in data:
        fields = ("Name", "Source", "Rating", "Reasons")
        entries = [{k: row[k] for k in fields if k in row} for row in data["entries"]]
        return dict(data, entries=entries)
    return data


def save(feature, data):
    data = _for_log(feature, data)
    os.makedirs(LOG_DIR, exist_ok=True)
    now = datetime.now()
    path = os.path.join(LOG_DIR, f"{now:%Y-%m-%d}.log")
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"time": now.isoformat(timespec="seconds"), "feature": feature, "data": data}) + "\n")
    return path
