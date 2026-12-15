"""Automated tests for Cybersecurity SOC Threat Scanner & Auditors."""

from fastapi.testclient import TestClient

from app.main import create_app
from app.security_auditor import compare_file_integrity


def test_soc_log_scanner_headers_and_entropy() -> None:
    app = create_app()
    with TestClient(app) as client:
        sample = client.get("/api/sample-scan")
        assert sample.status_code == 200
        scan = sample.json()["scan"]
        threat_types = {a["threat_type"] for a in scan["alerts"]}
        assert "SQL Injection" in threat_types
        assert "Cross-Site Scripting (XSS)" in threat_types
        assert "Path Traversal" in threat_types
        assert "Brute-Force Authentication Burst" in threat_types

        hdr = client.post("/api/audit-headers", json={"headers": {"X-Frame-Options": "DENY"}})
        assert hdr.status_code == 200
        assert hdr.json()["score"] == 15
        assert hdr.json()["grade"] == "F"

        weak_pw = client.post("/api/audit-password", json={"password": "password"})
        assert weak_pw.status_code == 200
        assert weak_pw.json()["rating"] == "Weak"

        strong_pw = client.post("/api/audit-password", json={"password": "V9$kP!2xL8#qR4mZ"})
        assert strong_pw.status_code == 200
        assert strong_pw.json()["rating"] == "Strong"


def test_file_integrity_monitor() -> None:
    base = compare_file_integrity({}, {"app.py": b"print('ok')", "config.env": b"MODE=prod"})
    check = compare_file_integrity(base["hashes"], {"app.py": b"print('tampered')"})
    assert not check["integrity_ok"]
    assert check["modified"] == ["app.py"]
    assert check["missing"] == ["config.env"]
