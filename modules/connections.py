"""Feature 3: active connections and remote IPs seen (uses `netstat -ano` and `tasklist`)."""
import csv
import io
import ipaddress

from modules.checks import CheckError, run as _run


def address(value):
    """Normalize netstat's bracketed, scoped and IPv4-mapped addresses."""
    ip = ipaddress.ip_address(value.strip("[]").split("%", 1)[0])
    return getattr(ip, "ipv4_mapped", None) or ip


def _process_names():
    names = {}
    for row in csv.reader(io.StringIO(_run(["tasklist", "/fo", "csv", "/nh"]))):
        if len(row) >= 2 and row[1].isdigit():
            names[row[1]] = row[0]
    if not names:
        raise CheckError("Could not read process names")
    return names


def _is_private(ip):
    return not address(ip).is_global


def tcp_rows(state):
    """Reject unexpected or localized netstat output instead of reporting an empty scan."""
    rows = []
    recognized = False
    states = {
        "LISTENING", "ESTABLISHED", "SYN_SENT", "SYN_RECEIVED", "SYN_RECV", "CLOSED", "CLOSE_WAIT",
        "FIN_WAIT_1", "FIN_WAIT_2", "FIN_WAIT1", "FIN_WAIT2", "CLOSING", "LAST_ACK", "TIME_WAIT",
        "DELETE_TCB", "BOUND",
    }
    for line in _run(["netstat", "-ano"]).splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "TCP":
            if len(parts) != 5 or parts[3] not in states or not parts[4].isdigit():
                raise CheckError("Could not interpret TCP connection data")
            recognized = True
            if parts[3] == state:
                rows.append(parts)
        elif parts[0] == "Proto" and parts[-1] == "PID":
            recognized = True
    if not recognized:
        raise CheckError("No recognizable TCP data from netstat")
    return rows


def get_connections():
    names = _process_names()
    result = []
    for _, _, remote, _, pid in tcp_rows("ESTABLISHED"):
        remote_ip, _, remote_port = remote.rpartition(":")
        result.append({
            "Remote IP": str(address(remote_ip)),
            "Port": remote_port,
            "Process": names.get(pid, f"PID {pid}"),
            "Type": "local" if _is_private(remote_ip) else "internet",
        })
    return result


def report():
    conns = get_connections()
    external = [c for c in conns if c["Type"] == "internet"]
    return {
        "Established connections": len(conns),
        "Internet connections": len(external),
        "Unique remote IPs": len({c["Remote IP"] for c in external}),
    }, external
