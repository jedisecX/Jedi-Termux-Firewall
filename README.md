# Jedi-Termux-Firewall
For toot

# jedi-firewall

Root-adaptive firewall and connection watchdog for Termux / Android, built stdlib-first for JediSec.

No two Android devices give you the same privilege level, so this tool detects what it's allowed to do and adapts instead of assuming root:

- **ACTIVE mode** (rooted device, `iptables` present) — manages a dedicated `JEDIFW` chain via `su -c`. Rules live in SQLite and sync to iptables on demand.
- **MONITOR mode** (no root — the common Termux case) — parses `/proc/net/{tcp,tcp6,udp,udp6}` directly, maps socket inodes to PIDs via `/proc/*/fd`, cross-checks every live connection against your rules and blocklist, logs to SQLite, raises alerts, and — with `--enforce` — sends `SIGTERM` to offending processes you own.

No real packet-level blocking is possible without root or a VpnService-based Android app. MONITOR mode is watch-log-alert-(optionally kill), not a true firewall — see [Limitations](#limitations).

## Features

- Automatic root / iptables capability detection at startup, no config needed
- SQLite + WAL persistence for rules, blocklist, connection log, and alerts
- Resume-safe: connection log dedupes on a SHA-256 tuple hash, safe to run in a loop
- Rule engine: allow/deny by IP, CIDR, port, protocol, direction, or process name
- Blocklist import from JSON, CSV, or plain-text (IP/CIDR per line, `tqdm` progress)
- Ruleset export/import with SHA-256 checksum verification
- Live curses dashboard, CRT green theme, color-coded verdicts
- `ThreadPoolExecutor` for concurrent verdict computation (DB writes stay single-threaded — sqlite3 connections aren't thread-safe)
- Zero required third-party dependencies (`tqdm` optional, degrades gracefully)

## Requirements

- Python 3.8+
- Termux (or any Linux/Android environment with `/proc/net`)
- Optional: `tqdm` (`pip install tqdm`) for import progress bars
- Optional: root + `iptables` for ACTIVE mode enforcement

## Install

```bash
git clone https://github.com/jedisecX/jedi-firewall.git
cd jedi-firewall
python3 jedi_firewall.py
```

## Usage

```bash
python3 jedi_firewall.py                    # interactive menu
python3 jedi_firewall.py --dashboard         # live curses dashboard
python3 jedi_firewall.py --status            # one-shot status summary
python3 jedi_firewall.py --enforce           # allow killing your own flagged PIDs (MONITOR mode)
python3 jedi_firewall.py --import-blocklist threat_ips.csv
python3 jedi_firewall.py --poll 5            # monitor poll interval in seconds (default 3)
```

### Interactive menu

```
1) Live dashboard
2) Status summary
3) Add rule (deny)
4) Add rule (allow)
5) Import blocklist (file)
6) Export ruleset (JSON + SHA-256)
7) One-shot connection scan
8) View recent alerts
9) Sync rules to iptables (ACTIVE mode only)
0) Exit
```

### Blocklist file formats

**CSV / plain text** (`ip_or_cidr,reason`):
```
185.220.101.1,known Tor exit node
45.155.205.0/24,scanning netblock
```

**JSON**:
```json
[
  {"ip": "185.220.101.1", "reason": "known Tor exit node"},
  {"ip": "45.155.205.0/24", "reason": "scanning netblock"}
]
```

## Data storage

All state lives in `~/.jedisec/firewall/firewall.db` (SQLite, WAL mode):

| Table | Purpose |
|---|---|
| `rules` | Manually added allow/deny rules |
| `blocklist` | Imported IP/CIDR blocklist entries |
| `connections_log` | Every scanned connection, deduped by tuple hash |
| `alerts` | Flagged/blocked/killed events |
| `state` | Reserved for future resume-state tracking |

## Limitations

- **No root, no packet blocking.** MONITOR mode cannot stop a connection before it's made — it can only detect, log, alert, and terminate the offending process after the fact. True pre-connection blocking without root requires a VpnService-based Android app, which is out of scope for a Termux CLI tool.
- **`--enforce` only kills processes you own** (or all processes if actually running as root). It will not touch system or other-app processes.
- IPv6 support in MONITOR mode parses `/proc/net/tcp6` and `udp6`, but ACTIVE mode's iptables rule builder currently targets IPv4 syntax only.
- Process-name rules (`proc:<name>`) match against `/proc/<pid>/comm` (or `cmdline` fallback), which can be spoofed by a determined adversary — treat as a hygiene signal, not a security boundary.

## JediSec conventions followed

stdlib-only where practical · Termux/Android-first · SQLite WAL persistence · SHA-256 integrity hashing · `ThreadPoolExecutor` concurrency · `tqdm` progress bars · CRT green ANSI aesthetics · resume-safe idempotent operation · graceful capability degradation (mirrors the ARP/nmap fallback pattern in `netmapper.py`)

## License

MIT — do what you want with it, no warranty.
