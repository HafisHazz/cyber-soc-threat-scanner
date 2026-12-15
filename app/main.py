"""FastAPI SOC Threat Scanner & Security Audit Portal."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.log_threat_engine import scan_security_logs
from app.security_auditor import audit_http_headers, audit_password_strength

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLES_DIR = BASE_DIR / "samples"
FRONTEND_DIR = BASE_DIR / "frontend"


class LogScanRequest(BaseModel):
    raw_logs: str = Field(..., min_length=5)
    brute_force_threshold: int = Field(default=5, ge=2, le=50)


class HeaderAuditRequest(BaseModel):
    headers: dict[str, str]


class PasswordAuditRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


def create_app() -> FastAPI:
    app = FastAPI(title="Cybersecurity SOC Threat Scanner", version="1.0.0")

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/sample-scan")
    def sample_scan() -> dict[str, object]:
        sample_file = SAMPLES_DIR / "security_events.log"
        raw = sample_file.read_text(encoding="utf-8") if sample_file.exists() else ""
        return {"raw_logs": raw, "scan": scan_security_logs(raw)}

    @app.post("/api/scan-logs")
    def scan_logs(req: LogScanRequest) -> dict[str, object]:
        return scan_security_logs(req.raw_logs, brute_force_threshold=req.brute_force_threshold)

    @app.post("/api/audit-headers")
    def check_headers(req: HeaderAuditRequest) -> dict[str, object]:
        return audit_http_headers(req.headers)

    @app.post("/api/audit-password")
    def check_password(req: PasswordAuditRequest) -> dict[str, object]:
        return audit_password_strength(req.password)

    if FRONTEND_DIR.exists():
        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(FRONTEND_DIR / "index.html")

    return app


app = create_app()
