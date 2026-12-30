# Day 4: Log File Analyzer

A command-line Python tool that reads system-style logs, summarizes events and
flags IP addresses with repeated failed logins. Part of my daily cybersecurity
and Python project challenge.

## Objectives
- Practise file handling, regular expressions and modular Python.
- Learn how defenders spot password-guessing attempts in logs.

## Features
- Reads logs line by line, with handling for missing or unreadable files
- Counts total, INFO, WARNING, ERROR and unrecognized entries
- Extracts and validates IPv4 addresses
- Detects failed SSH password logins
- Configurable alert threshold (no automatic blocking)
- Prints a report and saves a timestamped copy in `reports/`

## Technologies Used
Python 3.8+ standard library: `re`, `ipaddress`, `argparse`, `pathlib`,
`datetime`, `unittest`.

## Project Structure
```
Day-4-Log-File-Analyzer/
├── main.py            # command line and error handling
├── analyzer.py        # reading and parsing
├── detector.py        # suspicious IP rule
├── report.py          # report formatting and saving
├── sample_logs.txt    # fictional data
├── tests/test_project.py
├── reports/
├── README.md
├── requirements.txt
└── .gitignore
```

## Installation
Clone your copy of the repository and open the project folder. There is nothing
to install.

## How to Run
```bash
python main.py                       # analyze the sample log
python main.py path/to/file.log      # analyze another file
python main.py -t 5                  # alert at 5 failures
python -m unittest discover -s tests -v
```
On Linux or macOS, use `python3` if `python` is not available.

## Log Format
```
2026-12-29 08:05:40 WARNING sshd: Failed password for root from 203.0.113.45 port 41122 ssh2
```
This is a simplified format. Real syslog files need a different line pattern.

## Sample Output (excerpt)
```
SUMMARY
  Total log entries : 15
  INFO              : 4
  WARNING           : 9
  ERROR             : 2

SUSPICIOUS IP ADDRESSES (threshold: 3)
  [ALERT] 203.0.113.45 - 5 failed logins
  [ALERT] 198.51.100.23 - 3 failed logins
  Action: investigate manually. No IPs were blocked.
```

## What I Learned
- Using generators to process files without loading them fully into memory
- Writing and anchoring regular expressions for untrusted input
- Separating reading, detection and reporting into modules
- Testing normal, empty, missing and hostile input

## Limitations and Future Improvements
- No time window: failures spread over weeks count the same as a quick burst
- IPv4 extraction only; add IPv6
- Detect password spraying and a success after repeated failures
- Support real syslog / `auth.log` formats and CSV or JSON export

## Disclaimer
All log entries are fictional. Only analyze logs you are authorized to access.
