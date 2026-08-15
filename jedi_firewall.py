#!/usr/bin/env python3
"""
JediSec Firewall (jedi_firewall.py)
====================================
Provider-agnostic Termux/Android firewall & connection monitor.

Two operating modes, auto-detected at startup:
  ACTIVE  - device is rooted -> real iptables enforcement via a dedicated
            JEDIFW chain (block/allow by IP, CIDR, port, direction).
  MONITOR - no root -> passive watchdog. Parses /proc/net/{tcp,tcp6,udp,udp6},
            maps socket inodes to PIDs, cross-references against the
            rule/blocklist database, raises alerts, and (with --enforce)
            kills offending PIDs owned by the current user via os.kill.

Conventions: stdlib-only, SQLite WAL persistence, SHA-256 integrity hashing,
ThreadPoolExecutor concurrency, tqdm progress, CRT green ANSI aesthetics,
resume-safe idempotent operation, graceful degradation.

Usage:
    python3 jedi_firewall.py                 # interactive menu
    python3 jedi_firewall.py --dashboard      # live curses dashboard
    python3 jedi_firewall.py --status         # one-shot status report
    python3 jedi_firewall.py --enforce        # allow kill-on-match in monitor mode
"""

import os
import sys
import re
import json
import time
import sqlite3
import socket
import signal
import hashlib
import ipaddress
import argparse
import subprocess
import threading
import curses
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from tqdm import tqdm
except ImportError:
    def tqdm(iterable=None, total=None, desc=None, **kwargs):
        if iterable is not None:
            return iterable
        class _Dummy:
            def update(self, *a, **k): pass
            def close(self): pass
        return _Dummy()

# ---------------------------------------------------------------------------
# CRT green aesthetics
# ---------------------------------------------------------------------------
class C:
    RESET = "\033[0m"
    GREEN = "\033[32m"
    BGREEN = "\033[1;32m"
    DIM = "\033[2;32m"
    RED = "\033[1;31m"
    YELLOW = "\033[1;33m"
    CYAN = "\033[1;36m"
    WHITE = "\033[1;37m"

BANNER = f"""{C.BGREEN}
     _           _ _ ____              _____ _                        _ _
    | | ___  __| (_)  _ \\ ___  ___    |  ___(_)_ __ _____      ____ _| | |
 _  | |/ _ \\/ _` | | |_) / _ \\/ __|   | |_  | | '__/ _ \\ \\ /\\ / / _` | | |
| |_| |  __/ (_| | |  __/  __/ (__    |  _| | | | |  __/\\ V  V / (_| | | |
 \\___/ \\___|\\__,_|_|_|   \\___|\\___|   |_|   |_|_|  \\___| \\_/\\_/ \\__,_|_|_|
{C.DIM}          root-adaptive termux/android firewall + watchdog{C.RESET}
"""

APP_DIR = Path.home() / ".jedisec" / "firewall"
APP_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = APP_DIR / "firewall.db"
CHAIN = "JEDIFW"

# ---------------------------------------------------------------------------
# Database layer
# ---------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL CHECK(action IN ('allow','deny')),
    target TEXT NOT NULL,          -- IP, CIDR, or 'proc:<name>'
    port INTEGER,                  -- NULL = any port
    proto TEXT DEFAULT 'any',      -- tcp/udp/any
    direction TEXT DEFAULT 'out',  -- in/out/both
    reason TEXT,
    created_at TEXT NOT NULL,
    active INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS blocklist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL UNIQUE,   -- IP or CIDR
    source TEXT,
    reason TEXT,
    imported_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS connections_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    proto TEXT,
    local_addr TEXT,
    local_port INTEGER,
    remote_addr TEXT,
    remote_port INTEGER,
    state TEXT,
    pid INTEGER,
    pname TEXT,
    verdict TEXT,                  -- ok/flagged/blocked/killed
    tuple_hash TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    severity TEXT,
    message TEXT,
    remote_addr TEXT,
    pid INTEGER,
    pname TEXT
);
CREATE TABLE IF NOT EXISTS state (
    key TEXT PRIMARY KEY,
    value TEXT
);
"""

def db_connect():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_of(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(str(p).encode("utf-8", errors="replace"))
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Root detection
# ---------------------------------------------------------------------------
def has_root():
    """Non-destructive root probe. Cached in state table after first check."""
    if os.geteuid() == 0:
        return True
    for su_bin in ("su", "/system/bin/su", "/system/xbin/su"):
        try:
            proc = subprocess.run(
                [su_bin, "-c", "id -u"],
                capture_output=True, text=True, timeout=5
            )
            if proc.returncode == 0 and proc.stdout.strip() == "0":
                return True
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            continue
    return False


def run_as_root(cmd_str, timeout=10):
    """Run a shell command string via su -c. Returns CompletedProcess."""
    for su_bin in ("su", "/system/bin/su", "/system/xbin/su"):
        try:
            return subprocess.run(
                [su_bin, "-c", cmd_str],
                capture_output=True, text=True, timeout=timeout
            )
        except (FileNotFoundError, OSError):
            continue
    raise RuntimeError("no su binary available")


def iptables_available():
    for path in ("/system/bin/iptables", "/system/xbin/iptables", "iptables"):
        try:
            r = run_as_root(f"{path} -V")
            if r.returncode == 0:
                return path
        except Exception:
            continue
    return None


# ---------------------------------------------------------------------------
# ACTIVE MODE: iptables enforcement
# ---------------------------------------------------------------------------
class ActiveFirewall:
    def __init__(self, iptables_bin):
        self.ipt = iptables_bin
        self._ensure_chain()

    def _sh(self, args):
        return run_as_root(f"{self.ipt} {args}")

    def _ensure_chain(self):
        chk = self._sh(f"-L {CHAIN} -n")
        if chk.returncode != 0:
            self._sh(f"-N {CHAIN}")
            self._sh(f"-I OUTPUT -j {CHAIN}")
            self._sh(f"-I INPUT -j {CHAIN}")

    def apply_rule(self, action, target, port=None, proto="any", direction="out"):
        verdict = "DROP" if action == "deny" else "ACCEPT"
        chain_dir = "-d" if direction in ("out", "both") else "-s"
        parts = [f"-A {CHAIN}"]
        if proto != "any":
            parts.append(f"-p {proto}")
        parts.append(f"{chain_dir} {target}")
        if port:
            parts.append(f"--dport {port}" if direction != "in" else f"--sport {port}")
        parts.append(f"-j {verdict}")
        cmd = " ".join(parts)
        result = self._sh(cmd)
        return result.returncode == 0

    def flush(self):
        self._sh(f"-F {CHAIN}")

    def list_rules(self):
        r = self._sh(f"-L {CHAIN} -n --line-numbers")
        return r.stdout if r.returncode == 0 else ""

    def sync_from_db(self, conn):
        self.flush()
        cur = conn.execute("SELECT action,target,port,proto,direction FROM rules WHERE active=1")
        rows = cur.fetchall()
        ok = 0
        for action, target, port, proto, direction in rows:
            if self.apply_rule(action, target, port, proto, direction):
                ok += 1
        cur = conn.execute("SELECT target FROM blocklist")
        for (target,) in cur.fetchall():
            if self.apply_rule("deny", target, None, "any", "both"):
                ok += 1
        return ok


# ---------------------------------------------------------------------------
# MONITOR MODE: /proc-based passive watchdog
# ---------------------------------------------------------------------------
TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
    "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
    "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK",
    "0A": "LISTEN", "0B": "CLOSING",
}


def _hex_to_addr(hexaddr, hexport):
    port = int(hexport, 16)
    if len(hexaddr) == 8:  # IPv4
        raw = bytes.fromhex(hexaddr)
        # little-endian words per /proc/net/tcp format
        addr = socket.inet_ntoa(raw[::-1])
    else:  # IPv6 (32 hex chars)
        raw = bytes.fromhex(hexaddr)
        chunks = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
        addr = socket.inet_ntop(socket.AF_INET6, b"".join(chunks))
    return addr, port


def _inode_to_pid_map():
    """Build inode -> (pid, process name) map by scanning /proc/*/fd."""
    mapping = {}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except (FileNotFoundError, PermissionError):
        return mapping
    for pid in pids:
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except (FileNotFoundError, PermissionError, OSError):
            continue
        pname = None
        for fd in fds:
            try:
                link = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            m = re.match(r"socket:\[(\d+)\]", link)
            if m:
                if pname is None:
                    pname = _proc_name(pid)
                mapping[m.group(1)] = (int(pid), pname)
    return mapping


def _proc_name(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        try:
            with open(f"/proc/{pid}/cmdline") as f:
                return f.read().split("\x00")[0] or "?"
        except OSError:
            return "?"


def read_proc_net(proto_file, proto_label):
    """Parse a /proc/net/{tcp,tcp6,udp,udp6} table."""
    path = f"/proc/net/{proto_file}"
    entries = []
    try:
        with open(path) as f:
            lines = f.readlines()[1:]
    except (FileNotFoundError, PermissionError):
        return entries
    for line in lines:
        cols = line.split()
        if len(cols) < 10:
            continue
        local_hex, local_port_hex = cols[1].split(":")
        rem_hex, rem_port_hex = cols[2].split(":")
        state_hex = cols[3]
        inode = cols[9]
        local_addr, local_port = _hex_to_addr(local_hex, local_port_hex)
        remote_addr, remote_port = _hex_to_addr(rem_hex, rem_port_hex)
        state = TCP_STATES.get(state_hex, state_hex) if "tcp" in proto_file else "STATELESS"
        entries.append({
            "proto": proto_label, "local_addr": local_addr, "local_port": local_port,
            "remote_addr": remote_addr, "remote_port": remote_port,
            "state": state, "inode": inode,
        })
    return entries


def snapshot_connections():
    """Return a list of active connection dicts enriched with pid/process."""
    inode_map = _inode_to_pid_map()
    all_entries = []
    for fname, label in (("tcp", "tcp"), ("tcp6", "tcp6"), ("udp", "udp"), ("udp6", "udp6")):
        all_entries.extend(read_proc_net(fname, label))
    for e in all_entries:
        pid, pname = inode_map.get(e["inode"], (None, None))
        e["pid"] = pid
        e["pname"] = pname
        # skip unroutable / listen-only local-only noise for remote-focused checks
    return all_entries


class RuleEngine:
    """Loads rules + blocklist from DB into fast lookup structures."""

    def __init__(self, conn):
        self.conn = conn
        self.deny_nets = []
        self.allow_nets = []
        self.deny_ports = set()
        self.deny_procs = set()
        self.reload()

    def reload(self):
        self.deny_nets.clear()
        self.allow_nets.clear()
        self.deny_ports.clear()
        self.deny_procs.clear()
        cur = self.conn.execute("SELECT action,target,port FROM rules WHERE active=1")
        for action, target, port in cur.fetchall():
            if target.startswith("proc:"):
                if action == "deny":
                    self.deny_procs.add(target.split("proc:", 1)[1].lower())
                continue
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                continue
            (self.deny_nets if action == "deny" else self.allow_nets).append(net)
            if port:
                self.deny_ports.add(port)
        cur = self.conn.execute("SELECT target FROM blocklist")
        for (target,) in cur.fetchall():
            try:
                self.deny_nets.append(ipaddress.ip_network(target, strict=False))
            except ValueError:
                continue

    def verdict(self, entry):
        addr = entry.get("remote_addr")
        pname = (entry.get("pname") or "").lower()
        if pname and pname in self.deny_procs:
            return "flagged", f"process '{pname}' matches deny rule"
        if not addr or addr in ("0.0.0.0", "::", "127.0.0.1", "::1"):
            return "ok", None
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError:
            return "ok", None
        for net in self.allow_nets:
            if ip_obj in net:
                return "ok", None
        for net in self.deny_nets:
            if ip_obj in net:
                return "blocked", f"remote {addr} matches deny/blocklist net {net}"
        if entry.get("remote_port") in self.deny_ports:
            return "flagged", f"remote port {entry.get('remote_port')} is denied"
        return "ok", None


class Watchdog:
    """MONITOR mode passive watcher with optional enforcement (kill offending pid)."""

    def __init__(self, conn, enforce=False, poll_interval=3, max_workers=6):
        self.conn = conn
        self.enforce = enforce
        self.poll_interval = poll_interval
        self.engine = RuleEngine(conn)
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        self._stop = threading.Event()
        self.stats = {"scanned": 0, "flagged": 0, "blocked": 0, "killed": 0}

    def stop(self):
        self._stop.set()

    def _compute_verdict(self, entry):
        """Pure computation, safe to run in a worker thread (no DB access here)."""
        verdict, reason = self.engine.verdict(entry)
        tup_hash = sha256_of(entry["proto"], entry["remote_addr"], entry["remote_port"],
                              entry["local_port"], entry.get("pid"))
        return entry, verdict, reason, tup_hash

    def _apply_result(self, entry, verdict, reason, tup_hash):
        """DB writes + enforcement — always executed on the main thread."""
        try:
            self.conn.execute(
                """INSERT OR IGNORE INTO connections_log
                   (ts,proto,local_addr,local_port,remote_addr,remote_port,state,pid,pname,verdict,tuple_hash)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (now_iso(), entry["proto"], entry["local_addr"], entry["local_port"],
                 entry["remote_addr"], entry["remote_port"], entry["state"],
                 entry.get("pid"), entry.get("pname"), verdict, tup_hash),
            )
        except sqlite3.IntegrityError:
            pass
        if verdict in ("flagged", "blocked"):
            self.conn.execute(
                "INSERT INTO alerts (ts,severity,message,remote_addr,pid,pname) VALUES (?,?,?,?,?,?)",
                (now_iso(), "high" if verdict == "blocked" else "medium",
                 reason, entry.get("remote_addr"), entry.get("pid"), entry.get("pname")),
            )
            if verdict == "blocked":
                self.stats["blocked"] += 1
            else:
                self.stats["flagged"] += 1
            if self.enforce and entry.get("pid"):
                self._try_kill(entry["pid"], entry.get("pname"))
        self.stats["scanned"] += 1

    def _try_kill(self, pid, pname):
        try:
            if os.getuid() == 0 or _owned_by_current_user(pid):
                os.kill(pid, signal.SIGTERM)
                self.stats["killed"] += 1
                self.conn.execute(
                    "INSERT INTO alerts (ts,severity,message,pid,pname) VALUES (?,?,?,?,?)",
                    (now_iso(), "critical", "process terminated by watchdog", pid, pname),
                )
        except (ProcessLookupError, PermissionError):
            pass

    def scan_once(self):
        entries = snapshot_connections()
        # Fan out verdict computation to workers, but keep every sqlite3 call
        # on this (main) thread — connections are not thread-safe to share.
        futures = [self.executor.submit(self._compute_verdict, e) for e in entries]
        for f in as_completed(futures):
            entry, verdict, reason, tup_hash = f.result()
            self._apply_result(entry, verdict, reason, tup_hash)
        self.conn.commit()
        return entries

    def run_loop(self):
        while not self._stop.is_set():
            self.scan_once()
            self._stop.wait(self.poll_interval)


def _owned_by_current_user(pid):
    try:
        st = os.stat(f"/proc/{pid}")
        return st.st_uid == os.getuid()
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Blocklist ingestion
# ---------------------------------------------------------------------------
def import_blocklist(conn, path, source_label=None):
    p = Path(path)
    if not p.exists():
        print(f"{C.RED}[!] file not found: {path}{C.RESET}")
        return 0
    entries = []
    if p.suffix.lower() == ".json":
        data = json.loads(p.read_text())
        if isinstance(data, dict):
            data = data.get("blocklist", data.get("entries", []))
        for item in data:
            if isinstance(item, str):
                entries.append((item, None))
            elif isinstance(item, dict):
                entries.append((item.get("ip") or item.get("target"), item.get("reason")))
    else:
        for line in p.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(",")
            entries.append((parts[0].strip(), parts[1].strip() if len(parts) > 1 else None))

    added = 0
    for target, reason in tqdm(entries, desc="importing blocklist", unit="entry"):
        try:
            ipaddress.ip_network(target, strict=False)
        except (ValueError, TypeError):
            continue
        try:
            conn.execute(
                "INSERT OR IGNORE INTO blocklist (target,source,reason,imported_at) VALUES (?,?,?,?)",
                (target, source_label or p.name, reason, now_iso()),
            )
            added += 1
        except sqlite3.Error:
            continue
    conn.commit()
    return added


# ---------------------------------------------------------------------------
# Rule management helpers
# ---------------------------------------------------------------------------
def add_rule(conn, action, target, port=None, proto="any", direction="out", reason=None):
    conn.execute(
        """INSERT INTO rules (action,target,port,proto,direction,reason,created_at)
           VALUES (?,?,?,?,?,?,?)""",
        (action, target, port, proto, direction, reason, now_iso()),
    )
    conn.commit()


def export_ruleset(conn, path):
    cur = conn.execute("SELECT action,target,port,proto,direction,reason FROM rules WHERE active=1")
    rules = [dict(zip(("action", "target", "port", "proto", "direction", "reason"), row)) for row in cur.fetchall()]
    payload = json.dumps(rules, indent=2, sort_keys=True)
    checksum = sha256_of(payload)
    out = {"checksum": checksum, "exported_at": now_iso(), "rules": rules}
    Path(path).write_text(json.dumps(out, indent=2))
    return checksum


def verify_ruleset_file(path):
    data = json.loads(Path(path).read_text())
    rules = data.get("rules", [])
    expected = data.get("checksum")
    payload = json.dumps(rules, indent=2, sort_keys=True)
    return sha256_of(payload) == expected


# ---------------------------------------------------------------------------
# Curses dashboard
# ---------------------------------------------------------------------------
def dashboard(conn, watchdog_or_fw, mode):
    def _draw(stdscr):
        curses.curs_set(0)
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_GREEN, -1)
        curses.init_pair(2, curses.COLOR_RED, -1)
        curses.init_pair(3, curses.COLOR_YELLOW, -1)
        curses.init_pair(4, curses.COLOR_CYAN, -1)
        stdscr.nodelay(True)
        stdscr.timeout(1500)

        while True:
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            title = f" JEDISEC FIREWALL :: {mode} MODE "
            stdscr.addstr(0, max(0, (w - len(title)) // 2), title, curses.color_pair(4) | curses.A_BOLD)

            if mode == "MONITOR":
                entries = watchdog_or_fw.scan_once()
                stats = watchdog_or_fw.stats
                stdscr.addstr(2, 2, f"scanned:{stats['scanned']}  flagged:{stats['flagged']}  "
                                     f"blocked:{stats['blocked']}  killed:{stats['killed']}",
                              curses.color_pair(1))
                row = 4
                stdscr.addstr(row, 2, f"{'PROTO':<6}{'LOCAL':<22}{'REMOTE':<22}{'STATE':<12}{'PID':<8}{'PROC':<14}",
                              curses.A_UNDERLINE)
                row += 1
                engine = watchdog_or_fw.engine
                for e in entries:
                    if row >= h - 2:
                        break
                    verdict, _ = engine.verdict(e)
                    color = curses.color_pair(1)
                    if verdict == "blocked":
                        color = curses.color_pair(2)
                    elif verdict == "flagged":
                        color = curses.color_pair(3)
                    local = f"{e['local_addr']}:{e['local_port']}"
                    remote = f"{e['remote_addr']}:{e['remote_port']}"
                    line = f"{e['proto']:<6}{local:<22}{remote:<22}{e['state']:<12}{str(e.get('pid') or '-'): <8}{(e.get('pname') or '-')[:13]:<14}"
                    try:
                        stdscr.addstr(row, 2, line[:w - 4], color)
                    except curses.error:
                        pass
                    row += 1
            else:
                rules_text = watchdog_or_fw.list_rules()
                stdscr.addstr(2, 2, "ACTIVE iptables rules (JEDIFW chain):", curses.color_pair(1))
                for i, line in enumerate(rules_text.splitlines()[:h - 6]):
                    try:
                        stdscr.addstr(4 + i, 2, line[:w - 4], curses.color_pair(1))
                    except curses.error:
                        pass

            footer = " q: quit "
            stdscr.addstr(h - 1, 2, footer, curses.color_pair(4))
            stdscr.refresh()

            ch = stdscr.getch()
            if ch in (ord("q"), ord("Q")):
                break

    curses.wrapper(_draw)


# ---------------------------------------------------------------------------
# Interactive menu (JLR-style)
# ---------------------------------------------------------------------------
def print_status(conn, mode, fw=None):
    print(f"{C.BGREEN}[MODE]{C.RESET} {mode}")
    n_rules = conn.execute("SELECT COUNT(*) FROM rules WHERE active=1").fetchone()[0]
    n_block = conn.execute("SELECT COUNT(*) FROM blocklist").fetchone()[0]
    n_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    print(f"{C.GREEN}rules:{C.RESET} {n_rules}   {C.GREEN}blocklist entries:{C.RESET} {n_block}   {C.GREEN}alerts logged:{C.RESET} {n_alerts}")
    if mode == "ACTIVE" and fw:
        print(f"{C.DIM}{fw.list_rules()}{C.RESET}")


def interactive_menu(conn, mode, fw, watchdog, args):
    while True:
        print(f"""
{C.CYAN}== JEDISEC FIREWALL :: {mode} MODE =={C.RESET}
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
""")
        choice = input(f"{C.GREEN}jedifw> {C.RESET}").strip()
        if choice == "1":
            dashboard(conn, watchdog if mode == "MONITOR" else fw, mode)
        elif choice == "2":
            print_status(conn, mode, fw)
        elif choice == "3" or choice == "4":
            action = "deny" if choice == "3" else "allow"
            target = input("target (IP/CIDR or proc:<name>): ").strip()
            port = input("port (blank=any): ").strip()
            proto = input("proto [any/tcp/udp] (default any): ").strip() or "any"
            direction = input("direction [out/in/both] (default out): ").strip() or "out"
            reason = input("reason (optional): ").strip() or None
            add_rule(conn, action, target, int(port) if port else None, proto, direction, reason)
            if mode == "MONITOR":
                watchdog.engine.reload()
            print(f"{C.GREEN}[+] rule added{C.RESET}")
        elif choice == "5":
            path = input("path to blocklist file (.json/.csv/.txt): ").strip()
            added = import_blocklist(conn, path)
            print(f"{C.GREEN}[+] imported {added} entries{C.RESET}")
            if mode == "MONITOR":
                watchdog.engine.reload()
        elif choice == "6":
            outpath = input("export path (default ./ruleset_export.json): ").strip() or "ruleset_export.json"
            checksum = export_ruleset(conn, outpath)
            print(f"{C.GREEN}[+] exported -> {outpath}{C.RESET}\n{C.DIM}sha256: {checksum}{C.RESET}")
        elif choice == "7":
            entries = snapshot_connections()
            engine = RuleEngine(conn)
            for e in entries:
                v, reason = engine.verdict(e)
                color = C.GREEN if v == "ok" else (C.YELLOW if v == "flagged" else C.RED)
                print(f"{color}[{v.upper():8}]{C.RESET} {e['proto']:<5} {e['local_addr']}:{e['local_port']} -> "
                      f"{e['remote_addr']}:{e['remote_port']} pid={e.get('pid')} proc={e.get('pname')}")
        elif choice == "8":
            rows = conn.execute("SELECT ts,severity,message,remote_addr,pid,pname FROM alerts ORDER BY id DESC LIMIT 25").fetchall()
            for ts, sev, msg, addr, pid, pname in rows:
                color = C.RED if sev in ("high", "critical") else C.YELLOW
                print(f"{color}[{sev:8}]{C.RESET} {ts}  {msg}  ({addr} pid={pid} proc={pname})")
        elif choice == "9":
            if mode != "ACTIVE":
                print(f"{C.RED}[!] not rooted / iptables unavailable — cannot sync{C.RESET}")
            else:
                n = fw.sync_from_db(conn)
                print(f"{C.GREEN}[+] synced {n} rules to iptables chain {CHAIN}{C.RESET}")
        elif choice == "0":
            break
        else:
            print(f"{C.RED}invalid choice{C.RESET}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="JediSec Termux Firewall")
    parser.add_argument("--dashboard", action="store_true", help="launch live curses dashboard directly")
    parser.add_argument("--status", action="store_true", help="print one-shot status and exit")
    parser.add_argument("--enforce", action="store_true", help="MONITOR mode: allow killing offending user-owned PIDs")
    parser.add_argument("--import-blocklist", metavar="PATH", help="import blocklist file and exit")
    parser.add_argument("--poll", type=int, default=3, help="monitor poll interval seconds (default 3)")
    args = parser.parse_args()

    print(BANNER)
    conn = db_connect()

    root = has_root()
    ipt_bin = iptables_available() if root else None
    fw = None
    watchdog = None

    if root and ipt_bin:
        mode = "ACTIVE"
        fw = ActiveFirewall(ipt_bin)
        print(f"{C.BGREEN}[+] root detected, iptables at {ipt_bin} -> ACTIVE enforcement mode{C.RESET}")
    else:
        mode = "MONITOR"
        watchdog = Watchdog(conn, enforce=args.enforce, poll_interval=args.poll)
        reason = "no root" if not root else "iptables unavailable"
        print(f"{C.YELLOW}[!] {reason} -> falling back to MONITOR watchdog mode{C.RESET}")
        if args.enforce:
            print(f"{C.YELLOW}[!] enforce enabled: watchdog may SIGTERM your own flagged processes{C.RESET}")

    if args.import_blocklist:
        added = import_blocklist(conn, args.import_blocklist)
        print(f"{C.GREEN}[+] imported {added} entries{C.RESET}")
        return

    if args.status:
        print_status(conn, mode, fw)
        return

    if args.dashboard:
        dashboard(conn, watchdog if mode == "MONITOR" else fw, mode)
        return

    try:
        interactive_menu(conn, mode, fw, watchdog, args)
    except KeyboardInterrupt:
        print(f"\n{C.DIM}[.] exiting{C.RESET}")


if __name__ == "__main__":
    main()
