# LOGWATCH Professional Prototype

## Run
1. Install Python 3.10+
2. `pip install -r requirements.txt`
3. `streamlit run app.py`
4. Upload a Linux authentication `.log` or `.txt` file.

## Features
- Structured parsing of failed logins, invalid users, successful logins, and sudo activity.
- Per-source-IP failed-login aggregation and configurable brute-force threshold.
- Dashboard metrics, findings, source analysis, event filters, and TXT/CSV/JSON exports.

## Scope
This is a rule-based educational prototype. It analyses uploaded files only. It does not perform live monitoring, block IP addresses, or prove compromise. Alerts require analyst validation.
