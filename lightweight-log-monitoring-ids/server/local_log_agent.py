#!/usr/bin/env python3
"""
Log Monitor - Client Agent (Server VM version)
Tails auth.log, syslog, and systemd journal (for SSH events),
parses entries, and forwards them to the log monitor server via UDP.
"""

import socket
import threading
import time
import re
import os
import logging
import json
import subprocess
from datetime import datetime

# ── Configuration ──────────────────────────────────────────────
LOG_SOURCES = [
    "/var/log/auth.log",
    "/var/log/syslog"
]

SERVER_IP   = "127.0.0.1"  # server and agent on same VM
SERVER_PORT = 5140          # UDP port confirmed working

POLL_INTERVAL = 1
AGENT_LOG     = "/var/log/logmonitor_agent.log"

# ── Logging setup ──────────────────────────────────────────────
logging.basicConfig(
    filename=AGENT_LOG,
    level=logging.INFO,
    format="%(asctime)s [AGENT] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
console = logging.StreamHandler()
console.setLevel(logging.INFO)
logging.getLogger().addHandler(console)
logger = logging.getLogger(__name__)


def parse_log_line(line, source):
    line = line.strip()
    if not line:
        return None

    # Skip lines that are already LOGMONITOR-tagged to avoid feedback loops
    if "LOGMONITOR:" in line:
        return None

    parsed = {
        "timestamp":  datetime.now().isoformat(),
        "source":     os.path.basename(source),
        "raw":        line,
        "event_type": "generic",
        "username":   None,
        "ip_address": None,
        "process":    None,
    }

    proc_match = re.search(r'\w+\[\d+\]:', line)
    if proc_match:
        parsed["process"] = proc_match.group().split("[")[0]

    # SSH failed login
    if re.search(r'Failed password for', line, re.IGNORECASE):
        parsed["event_type"] = "ssh_failed_login"
        user_match = re.search(r'Failed password for (?:invalid user )?(\S+)', line)
        ip_match   = re.search(r'from (\d{1,3}(?:\.\d{1,3}){3})', line)
        if user_match: parsed["username"]   = user_match.group(1)
        if ip_match:   parsed["ip_address"] = ip_match.group(1)

    # SSH successful login
    elif re.search(r'Accepted password for|Accepted publickey for', line, re.IGNORECASE):
        parsed["event_type"] = "ssh_success_login"
        user_match = re.search(r'Accepted (?:password|publickey) for (\S+)', line)
        ip_match   = re.search(r'from (\d{1,3}(?:\.\d{1,3}){3})', line)
        if user_match: parsed["username"]   = user_match.group(1)
        if ip_match:   parsed["ip_address"] = ip_match.group(1)

    # sudo
    elif re.search(r'sudo:', line, re.IGNORECASE):
        parsed["event_type"] = "sudo_command"
        user_match = re.search(r'sudo\[\d+\]:\s+([\w-]+)\s*:', line)
        if user_match: parsed["username"] = user_match.group(1)
        if "incorrect password" in line.lower() or "authentication failure" in line.lower():
            parsed["event_type"] = "sudo_failure"

    # service events
    elif re.search(r'Started|Stopped|Starting|Stopping', line):
        parsed["event_type"] = "service_event"

    # session open/close
    elif re.search(r'session opened|session closed', line, re.IGNORECASE):
        parsed["event_type"] = "session_event"
        user_match = re.search(r'for user (\S+)', line)
        if user_match: parsed["username"] = user_match.group(1)

    return parsed


def forward_to_server(parsed):
    try:
        message = "LOGMONITOR:" + json.dumps(parsed) + "\n"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(message.encode("utf-8"), (SERVER_IP, SERVER_PORT))
    except Exception as e:
        logger.warning(f"Failed to forward log entry: {e}")


def tail_file(filepath):
    logger.info(f"Starting to tail: {filepath}")
    try:
        with open(filepath, "r") as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if line:
                    yield line
                else:
                    time.sleep(POLL_INTERVAL)
    except FileNotFoundError:
        logger.error(f"Log file not found: {filepath}. Retrying in 10s...")
        time.sleep(10)
    except PermissionError:
        logger.error(f"Permission denied reading {filepath}. Run as root.")


def monitor_source(filepath):
    while True:
        try:
            for line in tail_file(filepath):
                parsed = parse_log_line(line, filepath)
                if parsed:
                    forward_to_server(parsed)
        except Exception as e:
            logger.error(f"Error monitoring {filepath}: {e}. Restarting in 5s...")
            time.sleep(5)


def monitor_journal():
    logger.info("Starting journal monitor for SSH events")
    while True:
        try:
            cmd = ["journalctl", "-f", "--output=short-iso", "-n", "0", "_COMM=sshd", "+", "_COMM=sudo"]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            while True:
                line = proc.stdout.readline()
                if line:
                    parsed = parse_log_line(line, "/var/log/auth.log")
                    if parsed and parsed["event_type"] != "generic":
                        forward_to_server(parsed)
        except Exception as e:
            logger.error(f"Journal monitor error: {e}. Restarting in 5s...")
            time.sleep(5)


def main():
    logger.info("=" * 60)
    logger.info("Log Monitor Client Agent starting...")
    logger.info(f"Server: {SERVER_IP}:{SERVER_PORT} (UDP)")
    logger.info(f"Monitoring: {', '.join(LOG_SOURCES)}")
    logger.info("=" * 60)

    for source in LOG_SOURCES:
        if not os.path.exists(source):
            logger.warning(f"Log source not found: {source}")

    threads = []
    for source in LOG_SOURCES:
        t = threading.Thread(target=monitor_source, args=(source,), daemon=True)
        t.start()
        threads.append(t)
        logger.info(f"Started monitoring thread for: {source}")

    t = threading.Thread(target=monitor_journal, daemon=True)
    t.start()
    threads.append(t)
    logger.info("Started journal monitoring thread for SSH events")

    try:
        while True:
            time.sleep(60)
            logger.info(f"Agent heartbeat — monitoring {len(LOG_SOURCES)} sources + journal")
    except KeyboardInterrupt:
        logger.info("Agent stopped by user.")


if __name__ == "__main__":
    main()
