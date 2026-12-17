<p align="center">
  <img src="logo/logo.svg" alt="Simple Security System logo: a purple hexagon with three green S letters" width="120" height="120">
</p>

# Simple Security System

A small command-line security checker for Windows. It runs from a text menu and reports on your laptop's network, connections, downloads and startup items. It uses the Python standard library and built-in Windows tools. Python 3.11 or later is recommended.

## Run it

```powershell
git clone https://github.com/Rijkaard1/SimpleSecuritySystem.git
cd SimpleSecuritySystem
python main.py
```

The menu shows the current version and the date it was last updated.

## Features

| # | Option | What it does |
|---|--------|--------------|
| 1 | Current network info | Connection type, Wi-Fi name, local IP, router address |
| 2 | My public IP details | Public IP, ISP, city and country (via ipinfo.io) |
| 3 | Active connections | Remote IPs your laptop is connected to, and the program using each |
| 4 | Wi-Fi safety check | Rates the Wi-Fi encryption: SAFE / OK / WEAK / UNSAFE |
| 5 | Apps opened in 24 hours | Programs launched recently, with friendly names (Windows UserAssist) |
| 6 | Downloaded files check | Checks recent downloads for file type, source and signature. Unfinished downloads are PENDING |
| 7 | Find a file location | Search all drives by file name and extension |
| 8 | IP alerts | Watch for new addresses and changes in programs or ports, once or in live mode |
| 9 | Startup programs check | Checks registry entries, Startup folders and logon tasks. Unresolved shortcuts are UNKNOWN |
| 10 | Open ports check | Lists TCP listeners, loopback or non-loopback bindings, and active firewall profiles. Remote access is unverified |
| 11 | Risk score | Shows a 0–100 score (LOW / MODERATE / HIGH) or INCOMPLETE with the missing checks |
| 12 | Log viewer | Browse past scans by date, filter by feature, and open any entry in full |
| 13 | Run all and save to log | Runs the read-only checks, ends with the risk score and saves results to `logs/` |

Output is colored: red for WARNING / UNSAFE / HIGH, yellow for CAUTION, green for SAFE. Colors turn off automatically when output is piped or saved, or if the `NO_COLOR` environment variable is set.

## How to read the results

Run option 8 once to record the connections you want to use as a baseline. Existing histories work without conversion. A new program or uncommon port at a familiar address raises a HIGH alert, even after you trusted that address. A new common port alone raises a NEW alert. Use option 8 to review changes before trusting them.

Options 11 and 13 compare current connections with saved history without updating it or looking up remote owners. When a required check fails, the IP baseline is missing, or a file or shortcut is still pending or unverified, the assessment shows INCOMPLETE and lists the affected areas. Findings from the other checks remain visible. Option 13 continues after individual check or log errors and reports how many entries it saved.

## Settings

Edit `config.json` and restart the program. All settings are optional. Invalid settings trigger a warning and restore the defaults for that run.

| Setting | Default | Meaning |
|---|---|---|
| `download_days` | 30 | Number of days of Downloads history to check |
| `scan_interval_seconds` | 30 | Seconds to wait between live IP checks |
| `common_ports` | `[80, 443]` | TCP ports that do not raise HIGH by themselves |

Use positive whole numbers for the time settings and a list of port numbers from 1 to 65535.

## Limits

- Ratings are **heuristics, not an antivirus scan**. A signed file can still be unwanted, and an unsigned one can be harmless.
- Some details (such as program paths of system services) need administrator rights to read.
- The tool only reads information from your own laptop; it does not scan other devices.

## Privacy

- Options 2 and 13 contact ipinfo.io for your public IP details. Option 8 can send newly seen public IPs to ipinfo.io for owner information.
- New logs keep only the scheme and host of download URLs and omit startup commands and arguments. Older logs are unchanged. Logs can still include filenames, IPs, network names and app history. Review them before sharing.
- The `logs/` directory, `known_ips.json` and `known_ips.json.bak` are excluded from Git. Option 8 writes history and backup through temporary files. If the main file is missing or damaged, the program warns you before using a valid backup. If neither copy is usable, it leaves the damaged files alone. A new baseline is created only when both files are absent.

## Tests

Run `python -m unittest -v` on Windows with Python 3.11 or later. Tests use temporary folders and simulated scan results.

## Versions

The current version and update date live in [`version.json`](version.json). The project page on the website reads that file, so visitors always see the latest version. See [`CHANGELOG.md`](CHANGELOG.md) for what changed.
