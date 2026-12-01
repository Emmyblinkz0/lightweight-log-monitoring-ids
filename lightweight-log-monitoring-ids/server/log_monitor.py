#!/usr/bin/env python3
"""
Log Monitor - Server
Runs on the SERVER VM. Listens for incoming log entries from the
client agent via UDP, stores them in SQLite, runs detection rules,
and generates plain English alerts.
"""

import sqlite3
import json
import re
import time
import logging
import threading
import socket
from datetime import datetime, timedelta
from pathlib import Path

# ── Configuration ──────────────────────────────────────────────
BASE_DIR           = Path(__file__).parent
RULES_FILE         = BASE_DIR / "rules.json"
DB_PATH            = BASE_DIR / "logs.db"
ALERT_LOG          = BASE_DIR / "alerts.log"
LISTEN_PORT        = 5140          # UDP port confirmed working; must match SERVER_PORT in log_agent.py
RETENTION_DAYS     = 30
DETECTION_INTERVAL = 10
ALERT_COOLDOWN_SECONDS = 120

# ── Logging setup ──────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [SERVER] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(BASE_DIR / "server.log")
    ]
)
logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────
# DATABASE
# ──────────────────────────────────────────────────────────────

def init_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS log_entries (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            received_at TEXT NOT NULL,
            timestamp   TEXT,
            source      TEXT,
            event_type  TEXT,
            username    TEXT,
            ip_address  TEXT,
            process     TEXT,
            raw         TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS alerts_fired (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            fired_at  TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity  TEXT,
            detail    TEXT
        )
    """)
    c.execute("CREATE INDEX IF NOT EXISTS idx_event_type ON log_entries(event_type)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_ip         ON log_entries(ip_address)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_username   ON log_entries(username)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_received   ON log_entries(received_at)")
    conn.commit()
    conn.close()
    logger.info(f"Database ready: {DB_PATH}")


def store_entry(entry: dict):
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("""
        INSERT INTO log_entries
            (received_at, timestamp, source, event_type, username, ip_address, process, raw)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().isoformat(),
        entry.get("timestamp"),
        entry.get("source"),
        entry.get("event_type"),
        entry.get("username"),
        entry.get("ip_address"),
        entry.get("process"),
        entry.get("raw", "")[:1000]
    ))
    conn.commit()
    conn.close()


def purge_old_entries():
    cutoff = (datetime.now() - timedelta(days=RETENTION_DAYS)).isoformat()
    conn = sqlite3.connect(DB_PATH, timeout=10)
    c = conn.execute("DELETE FROM log_entries WHERE received_at < ?", (cutoff,))
    deleted = c.rowcount
    conn.commit()
    conn.close()
    if deleted:
        logger.info(f"Purged {deleted} entries older than {RETENTION_DAYS} days")


# ──────────────────────────────────────────────────────────────
# RULE LOADING
# ──────────────────────────────────────────────────────────────

REQUIRED_FIELDS = ["name", "event_type", "threshold", "window_seconds",
                   "alert_message", "recommended_action"]

def load_rules():
    if not RULES_FILE.exists():
        logger.error(f"rules.json not found at {RULES_FILE}")
        return []
    try:
        with open(RULES_FILE) as f:
            raw = json.load(f)
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON in rules.json: {e}")
        return []

    valid = []
    for i, rule in enumerate(raw):
        name = rule.get("name", f"Rule #{i+1}")
        if not rule.get("enabled", True):
            logger.info(f"Rule '{name}' disabled — skipping.")
            continue
        missing = [f for f in REQUIRED_FIELDS if f not in rule]
        if missing:
            logger.warning(f"Rule '{name}' missing fields {missing} — skipped.")
            continue
        if not isinstance(rule["threshold"], int) or rule["threshold"] < 1:
            logger.warning(f"Rule '{name}' invalid threshold — skipped.")
            continue
        if not isinstance(rule["window_seconds"], int) or rule["window_seconds"] < 1:
            logger.warning(f"Rule '{name}' invalid window_seconds — skipped.")
            continue
        valid.append(rule)
        logger.info(f"Loaded rule: '{name}'")

    logger.info(f"{len(valid)} rule(s) active.")
    return valid


# ──────────────────────────────────────────────────────────────
# DETECTION
# ──────────────────────────────────────────────────────────────

_cooldowns = {}

def _within_hours(active_hours, invert):
    now   = datetime.now().time()
    start = datetime.strptime(active_hours["start"], "%H:%M").time()
    end   = datetime.strptime(active_hours["end"],   "%H:%M").time()
    inside = start <= now <= end
    return (not inside) if invert else inside


def _count(conn, event_type, window_secs, group_by, group_value):
    cutoff = (datetime.now() - timedelta(seconds=window_secs)).isoformat()
    if group_by and group_value:
        col = "ip_address" if group_by == "ip_address" else "username"
        c = conn.execute(
            f"SELECT COUNT(*) FROM log_entries WHERE event_type=? AND {col}=? AND received_at>=?",
            (event_type, group_value, cutoff)
        )
    else:
        c = conn.execute(
            "SELECT COUNT(*) FROM log_entries WHERE event_type=? AND received_at>=?",
            (event_type, cutoff)
        )
    return c.fetchone()[0]


def _distinct_groups(conn, event_type, window_secs, group_by):
    cutoff = (datetime.now() - timedelta(seconds=window_secs)).isoformat()
    col = "ip_address" if group_by == "ip_address" else "username"
    c = conn.execute(
        f"SELECT DISTINCT {col} FROM log_entries WHERE event_type=? AND received_at>=? AND {col} IS NOT NULL",
        (event_type, cutoff)
    )
    return [row[0] for row in c.fetchall()]


def evaluate_rules(rules):
    conn = sqlite3.connect(DB_PATH, timeout=10)
    alerts = []

    for rule in rules:
        name       = rule["name"]
        event_type = rule["event_type"]
        threshold  = rule["threshold"]
        window     = rule["window_seconds"]
        group_by   = rule.get("group_by")
        severity   = rule.get("severity", "WARNING")
        excluded   = rule.get("excluded_users", [])
        ah         = rule.get("active_hours")
        invert     = rule.get("invert_hours", False)

        if ah and not _within_hours(ah, invert):
            continue

        group_values = _distinct_groups(conn, event_type, window, group_by) if group_by else [None]

        for gv in group_values:
            if group_by == "username" and gv in excluded:
                continue

            if "precondition" in rule:
                pre = rule["precondition"]
                if _count(conn, pre["event_type"], pre["window_seconds"], group_by, gv) < pre.get("min_count", 1):
                    continue

            count = _count(conn, event_type, window, group_by, gv)
            if count < threshold:
                continue

            key = f"{name}:{gv}"
            last = _cooldowns.get(key)
            if last and (datetime.now() - last).seconds < ALERT_COOLDOWN_SECONDS:
                continue

            detail = {"rule": name, "event_count": count, "window_seconds": window}
            if gv:
                detail[group_by] = gv

            alerts.append({
                "severity":           severity,
                "rule_name":          name,
                "alert_message":      rule["alert_message"],
                "recommended_action": rule["recommended_action"],
                "detail":             detail
            })
            _cooldowns[key] = datetime.now()

    conn.close()
    return alerts


# ──────────────────────────────────────────────────────────────
# ALERTING
# ──────────────────────────────────────────────────────────────

ICONS = {"CRITICAL": "🚨 CRITICAL", "WARNING": "⚠️  WARNING", "INFO": "ℹ️  INFO"}

def write_alert(alert):
    icon   = ICONS.get(alert["severity"], "⚠️  ALERT")
    now    = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    detail = alert["detail"]

    lines = [
        "",
        "=" * 65,
        f"  {icon}",
        f"  Rule    : {alert['rule_name']}",
        f"  Time    : {now}",
        "-" * 65,
        f"  {alert['alert_message']}",
        "",
    ]
    if detail.get("ip_address"):
        lines.append(f"  Source IP    : {detail['ip_address']}")
    if detail.get("username"):
        lines.append(f"  User Account : {detail['username']}")
    lines.append(f"  Event Count  : {detail['event_count']} in last {detail['window_seconds']}s")
    lines.append("")
    lines.append(f"  RECOMMENDED ACTION:")
    lines.append(f"  {alert['recommended_action']}")
    lines.append("=" * 65)

    output = "\n".join(lines)
    print(output)

    with open(ALERT_LOG, "a") as f:
        f.write(output + "\n")

    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute(
        "INSERT INTO alerts_fired (fired_at, rule_name, severity, detail) VALUES (?,?,?,?)",
        (datetime.now().isoformat(), alert["rule_name"], alert["severity"], json.dumps(detail))
    )
    conn.commit()
    conn.close()


# ──────────────────────────────────────────────────────────────
# UDP RECEIVER
# ──────────────────────────────────────────────────────────────

def handle_datagram(data, addr):
    try:
        for line in data.decode("utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line.startswith("LOGMONITOR:"):
                continue
            try:
                entry = json.loads(line[len("LOGMONITOR:"):])
                store_entry(entry)
            except json.JSONDecodeError:
                pass
    except Exception as e:
        logger.warning(f"Datagram handler error: {e}")


def udp_listener():
    logger.info(f"UDP listener started on port {LISTEN_PORT}")
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", LISTEN_PORT))
    while True:
        try:
            data, addr = srv.recvfrom(65535)
            t = threading.Thread(target=handle_datagram, args=(data, addr), daemon=True)
            t.start()
        except Exception as e:
            logger.error(f"UDP listener error: {e}")


# ──────────────────────────────────────────────────────────────
# DETECTION LOOP + MAIN
# ──────────────────────────────────────────────────────────────

def detection_loop(rules):
    logger.info(f"Detection engine running every {DETECTION_INTERVAL}s")
    purge_counter = 0
    while True:
        time.sleep(DETECTION_INTERVAL)
        try:
            for alert in evaluate_rules(rules):
                write_alert(alert)
            purge_counter += 1
            if purge_counter >= 360:
                purge_old_entries()
                purge_counter = 0
        except Exception as e:
            logger.error(f"Detection engine error: {e}")


def main():
    logger.info("=" * 65)
    logger.info("Log Monitor Server starting...")
    logger.info(f"Database  : {DB_PATH}")
    logger.info(f"Alert log : {ALERT_LOG}")
    logger.info(f"Rules file: {RULES_FILE}")
    logger.info(f"Listen port: {LISTEN_PORT} (UDP)")
    logger.info("=" * 65)

    init_db()

    rules = load_rules()
    if not rules:
        logger.warning("No valid rules loaded. No alerts will fire.")

    threading.Thread(target=udp_listener,              daemon=True).start()
    threading.Thread(target=detection_loop, args=(rules,), daemon=True).start()

    logger.info("Server is running. Press Ctrl+C to stop.")
    logger.info(f"Alerts will be written to: {ALERT_LOG}")

    try:
        while True:
            time.sleep(60)
            logger.info("Server heartbeat — monitoring active.")
    except KeyboardInterrupt:
        logger.info("Server stopped by user.")


if __name__ == "__main__":
    main()
