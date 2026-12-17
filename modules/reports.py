"""Collect one report at a time so failures stay local to that check."""
from modules import connections, file_monitor, ip_details, network_info, open_ports, recent_apps, startup_check, wifi_safety
from modules.checks import CheckError, error_message


# A report returns a dictionary or a (summary, rows) pair.
REPORTS = {
    "network": (network_info, None),
    "ip_details": (ip_details, None),
    "connections": (connections, "internet"),
    "wifi_safety": (wifi_safety, None),
    "recent_apps": (recent_apps, "apps"),
    "file_monitor": (file_monitor, "files"),
    "startup_check": (startup_check, "entries"),
    "open_ports": (open_ports, "ports"),
}


def collect(feature):
    module, rows = REPORTS[feature]
    try:
        result = module.report()
        if rows is None:
            if not isinstance(result, dict):
                raise CheckError("Invalid report")
            return result
        summary, items = result
        if not isinstance(summary, dict) or not isinstance(items, list) or not all(isinstance(r, dict) for r in items):
            raise CheckError("Invalid report")
        if summary.get("Error"):
            return {"Error": summary["Error"]}
        return {"summary": summary, rows: items}
    except Exception as exc:
        return {"Error": error_message(exc)}
