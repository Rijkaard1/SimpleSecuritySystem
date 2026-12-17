"""Local settings shared by individual checks and full assessments."""
import json
import warnings
from pathlib import Path


def load(path):
    defaults = {"download_days": 30, "scan_interval_seconds": 30, "common_ports": [80, 443]}
    try:
        with path.open(encoding="utf-8") as f:
            values = json.load(f)
        if not isinstance(values, dict) or values.keys() - defaults.keys():
            raise ValueError
        settings = {**defaults, **values}
        for key in ("download_days", "scan_interval_seconds"):
            if type(settings[key]) is not int or not 1 <= settings[key] <= 2**31 - 1:
                raise ValueError
        ports = settings["common_ports"]
        if not isinstance(ports, list) or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
            raise ValueError
        return settings
    except FileNotFoundError:
        return defaults
    except (OSError, ValueError):
        warnings.warn("Invalid or unreadable config.json. Using built-in defaults.", stacklevel=2)
        return defaults


SETTINGS = load(Path(__file__).resolve().parent.parent / "config.json")
