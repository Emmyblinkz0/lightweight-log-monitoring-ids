# Lightweight Log Monitoring & Intrusion Detection System

Final-year BSc (Hons) Cyber Security project developed to explore affordable, understandable security monitoring for small organisations.

## Overview

The project uses Python to collect Linux authentication and system log events, forward them over **UDP port 5140** to a central server, store them in **SQLite**, and evaluate rule-based detections. When a rule triggers, the server creates a plain-English alert with a recommended action.

**This is an academic proof of concept for an isolated VM laboratory, not a production security product.** UDP messages are not encrypted or authenticated; do not expose the listener to the public internet.

## Architecture

```text
Client Ubuntu VM                           Server Ubuntu VM
+----------------------------+             +------------------------------+
| /var/log/auth.log          |             | UDP listener (port 5140)     |
| /var/log/syslog            |             |                              |
| Python client/log_agent.py |--- UDP ---->| Python server/log_monitor.py |
+----------------------------+             | SQLite logs.db (local only)  |
                                           | Detection rules: rules.json  |
                                           | alerts.log (local only)      |
                                           +------------------------------+
```

A separate optional `server/local_log_agent.py` allows local monitoring on the server VM and sends to `127.0.0.1:5140`.

## Detection rules

1. SSH brute-force attempts from the same IP address.
2. A successful SSH login following repeated failures.
3. Sudo privilege-use events.
4. Repeated sudo authentication failures.
5. Unusual system service activity using a configured time window.

**Known limitation:** the fifth rule has an `invert_hours` configuration that currently evaluates the configured daytime window, even though its alert wording describes *out-of-hours* activity. This needs to be corrected and retested before claiming reliable out-of-hours detection.

## Additional functionality

- Plain-English alert messages and recommended actions.
- 120-second alert cooldown.
- 30-day database log retention.
- Rule evaluation approximately every 10 seconds.

## Project testing

The development database in the original project archive recorded **1,183 log events and 35 alert records**, with alerts from all five named rules. This demonstrates that alerts were generated; it **does not** establish detection accuracy, sensitivity, or a false-positive rate.

Raw logs, databases, and generated alert files are intentionally **not** included in this public-source package because they may contain usernames, network addresses, and other private information.

## Source layout

```text
server/
  log_monitor.py        # Collects forwarded events, stores SQLite records, evaluates rules
  rules.json            # Detection rules and alert text
  local_log_agent.py    # Optional agent for running on the server VM
client/
  log_agent.py          # Agent for a separate Ubuntu client VM
README.md
.gitignore
```

## Running in an isolated lab

The code uses Python's standard library; it does not require third-party Python packages.

1. Create two Ubuntu VMs with network connectivity to each other. Ensure the client VM can send **UDP 5140** to the server VM; restrict the firewall rule to your trusted lab network. Make sure any existing SSH management access is allowed before modifying firewall settings.
2. Put the `server` directory on the server VM and the `client` directory on the client VM.
3. On the **client VM**, open `client/log_agent.py` and replace `REPLACE_WITH_SERVER_VM_IP` with the actual server VM IP address.
4. On the **server VM**, run `sudo python3 server/log_monitor.py` from the directory containing the server folder. The server creates its SQLite database and log output locally.
5. On the **client VM**, run `sudo python3 client/log_agent.py` from the directory containing the client folder. Elevated permissions may be required to read system logs and write the agent log in `/var/log`.
6. Generate safe test events in your **own lab VMs** and inspect the server console, database, and alert output. Do not perform unauthorised testing against other machines.

The original archived `setup.py` has been excluded because it configures a **separate rsyslog-forwarding approach using port 514**, which does not match this direct Python-agent configuration on UDP 5140.

## Next improvements

- Correct and retest the fifth rule's time-window behaviour.
- Add reproducible synthetic test data and automated tests.
- Improve secure transport and message authentication for use outside a trusted lab.
- Add a simple documented setup script matching this architecture.

## Attribution

Academic final-year project, Robert Gordon University, 2026.
