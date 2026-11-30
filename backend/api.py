"""FastAPI service for Cloud IAM Permission Analyzer."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .analyzer import analyze_policy
from .aws_reader import retrieve_policy
from .database import get_report, init_db, list_reports, save_report


class AnalyzeRequest(BaseModel):
    policy: dict[str, Any]
    source_name: str = Field(default="API policy", max_length=255)


class RetrieveRequest(BaseModel):
    policy_arn: str = Field(min_length=10, max_length=512)
    version_id: str | None = Field(default=None, max_length=128)


app = FastAPI(
    title="Cloud IAM Permission Analyzer API",
    version="1.0.0",
    description="Read-only IAM policy analysis, reporting, and optional ambient-credential retrieval.",
)

allowed_origins = [origin.strip() for origin in os.getenv("CORS_ORIGINS", "*").split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup() -> None:
    init_db()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "cloud-iam-permission-analyzer"}


@app.post("/api/v1/analyze")
def analyze(request: AnalyzeRequest) -> dict[str, Any]:
    try:
        report = analyze_policy(request.policy, request.source_name)
        return save_report(report)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/analyze-from-arn")
def analyze_from_arn(request: RetrieveRequest) -> dict[str, Any]:
    try:
        policy, source_name = retrieve_policy(request.policy_arn, request.version_id)
        return save_report(analyze_policy(policy, source_name))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Unable to retrieve policy read-only: {exc}") from exc


@app.get("/api/v1/reports")
def reports(limit: int = 20) -> list[dict[str, Any]]:
    return list_reports(limit)


@app.get("/api/v1/reports/{report_id}")
def report(report_id: str) -> dict[str, Any]:
    result = get_report(report_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return result

