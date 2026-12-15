"""SOC log threat detection engine: brute-force bursts, SQLi, XSS, path traversal, and recon."""

from __future__ import annotations

import re
import urllib.parse
from collections import Counter

LOG_LINE_RE = re.compile(
    r"^(?P<ts>\S+)\s+src_ip=(?P<ip>\S+)\s+event=(?P<event>\S+)\s+user=(?P<user>\S+)\s+status=(?P<status>\d+)\s+path=(?P<path>.+)$"
)

SIGNATURES = [
    ("SQL Injection", "CRITICAL", "T1190", re.compile(r"(union\s+select|or\s+1=1|sleep\(|drop\s+table|--\s*$)", re.I)),
    ("Cross-Site Scripting (XSS)", "HIGH", "T1059.007", re.compile(r"(<script|onerror=|onload=|javascript:)", re.I)),
    ("Path Traversal", "HIGH", "T1083", re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)", re.I)),
    ("Sensitive File Recon", "MEDIUM", "T1595", re.compile(r"(/\.env|/wp-login\.php|/\.git/config|/phpinfo\.php)", re.I)),
]


def scan_security_logs(raw_logs: str, brute_force_threshold: int = 5) -> dict[str, object]:
    """Scan security event logs and return categorized threat findings and attacker IP summary."""
    findings: list[dict[str, object]] = []
    failed_auth_by_ip: Counter[str] = Counter()
    ip_hits: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    total_events = 0

    for line_no, raw in enumerate(raw_logs.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        total_events += 1
        match = LOG_LINE_RE.match(line)
        if not match:
            continue

        ip = match.group("ip")
        event = match.group("event")
        status = int(match.group("status"))
        decoded_path = urllib.parse.unquote(match.group("path"))

        if "AUTH_FAILED" in event or status == 401:
            failed_auth_by_ip[ip] += 1

        for threat_type, sev, mitre, pattern in SIGNATURES:
            if pattern.search(decoded_path):
                ip_hits[ip] += 1
                severity_counts[sev] += 1
                findings.append({
                    "line": line_no,
                    "timestamp": match.group("ts"),
                    "src_ip": ip,
                    "threat_type": threat_type,
                    "severity": sev,
                    "mitre_attack": mitre,
                    "evidence": decoded_path[:120],
                })

    for ip, count in failed_auth_by_ip.items():
        if count >= brute_force_threshold:
            ip_hits[ip] += count
            severity_counts["CRITICAL"] += 1
            findings.append({
                "line": None,
                "timestamp": "Aggregated",
                "src_ip": ip,
                "threat_type": "Brute-Force Authentication Burst",
                "severity": "CRITICAL",
                "mitre_attack": "T1110",
                "evidence": f"{count} failed auth attempts from {ip} (threshold={brute_force_threshold})",
            })

    return {
        "total_events_scanned": total_events,
        "total_alerts": len(findings),
        "severity_counts": dict(severity_counts),
        "top_attacker_ips": [{"ip": ip, "events": cnt} for ip, cnt in ip_hits.most_common(10)],
        "alerts": findings,
    }
