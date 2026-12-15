# Cybersecurity SOC Threat Scanner & Audit Workbench

A **Cybersecurity & SOC Operations** platform built with **Python FastAPI**, providing automated log threat detection mapped to **MITRE ATT&CK**, HTTP security header grading, password entropy auditing, and SHA-256 file integrity verification.

## Capabilities
- **SIEM Log Threat Detector (`app/log_threat_engine.py`):** Flags SSH/auth brute-force bursts (`T1110`), SQL Injection (`T1190`), XSS (`T1059.007`), Path Traversal (`T1083`), and sensitive file reconnaissance (`T1595`).
- **HTTP Security Header Auditor (`app/security_auditor.py`):** Grades HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **Password Entropy & SHA-256 File Integrity:** Evaluates policy compliance and detects modified/missing baseline files.

## Quick Start

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
pytest -v
```
