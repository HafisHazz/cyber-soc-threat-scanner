"""Security auditing utilities: HTTP headers, password entropy, and SHA-256 file integrity."""

from __future__ import annotations

import hashlib
import math
import re

RECOMMENDED_HEADERS = {
    "strict-transport-security": ("HSTS", 20, "max-age=31536000; includeSubDomains"),
    "content-security-policy": ("CSP", 25, "default-src 'self'"),
    "x-frame-options": ("X-Frame-Options", 15, "DENY"),
    "x-content-type-options": ("X-Content-Type-Options", 15, "nosniff"),
    "referrer-policy": ("Referrer-Policy", 15, "strict-origin-when-cross-origin"),
    "permissions-policy": ("Permissions-Policy", 10, "camera=(), microphone=()"),
}

COMMON_WEAK = {"password", "123456", "admin123", "qwerty", "letmein", "welcome1"}


def audit_http_headers(headers: dict[str, str]) -> dict[str, object]:
    """Score HTTP response security headers out of 100 and list missing controls."""
    normalized = {k.strip().lower(): v.strip() for k, v in headers.items()}
    score = 0
    present = []
    missing = []

    for key, (label, weight, recommended) in RECOMMENDED_HEADERS.items():
        if key in normalized and normalized[key]:
            score += weight
            present.append({"header": label, "value": normalized[key]})
        else:
            missing.append({"header": label, "recommended": recommended, "points": weight})

    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {"score": score, "grade": grade, "present": present, "missing": missing}


def audit_password_strength(password: str) -> dict[str, object]:
    """Compute password character pool entropy and policy compliance without retaining secrets."""
    length = len(password)
    pool = 0
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))

    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_symbol:
        pool += 32

    entropy_bits = round(length * math.log2(max(1, pool)), 1) if length > 0 else 0.0
    warnings = []
    if length < 12:
        warnings.append("Minimum recommended length is 12 characters")
    if not (has_lower and has_upper and has_digit and has_symbol):
        warnings.append("Mix uppercase, lowercase, digits, and symbols")
    if password.lower() in COMMON_WEAK:
        warnings.append("Matches known breached/common password pattern")
        entropy_bits = min(entropy_bits, 15.0)

    rating = "Strong" if entropy_bits >= 65 and not warnings else "Moderate" if entropy_bits >= 45 else "Weak"
    return {
        "length": length,
        "entropy_bits": entropy_bits,
        "rating": rating,
        "warnings": warnings,
    }


def compare_file_integrity(baseline: dict[str, str], current_files: dict[str, bytes]) -> dict[str, object]:
    """Verify SHA-256 digests against a baseline manifest and classify drift."""
    current_hashes = {name: hashlib.sha256(content).hexdigest() for name, content in current_files.items()}
    modified = [name for name, h in baseline.items() if name in current_hashes and current_hashes[name] != h]
    missing = [name for name in baseline if name not in current_hashes]
    added = [name for name in current_hashes if name not in baseline]
    unchanged = [name for name, h in baseline.items() if current_hashes.get(name) == h]

    return {
        "integrity_ok": not (modified or missing),
        "unchanged_count": len(unchanged),
        "modified": modified,
        "missing": missing,
        "added": added,
        "hashes": current_hashes,
    }
