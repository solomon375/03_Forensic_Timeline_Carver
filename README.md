# Forensic Timeline Carver & Threat Intelligence Engine

## Overview
A Python-based incident response tool designed to ingest chaotic, out-of-order Linux system logs and mathematically reconstruct a cyberattack timeline. The tool features an automated Threat Intelligence filter that cross-references event data against a targeted list of Indicators of Compromise (IoCs) and flags malicious actions in real-time.

## Core Features
* **Chronological Sorting:** Utilizes Python's `datetime` library to parse raw syslog strings (`%b %d %H:%M:%S`) into mathematical time objects. This completely bypasses standard alphabetical sorting errors and prevents the classic Linux year-rollover (1900) bug.
* **Threat Detection:** Implements a dynamic Boolean flag engine that scans timeline events for suspicious keywords (e.g., unauthorized root access, malware deployment, database deletion).
* **Visual Alerting:** Injects ANSI escape codes directly into the terminal output to visually highlight critical security alerts in red, allowing for rapid forensic analysis while maintaining the full context of surrounding benign logs.

## Usage
Run the analyzer from a Linux terminal against a target log file:
```bash
python3 carver.py
