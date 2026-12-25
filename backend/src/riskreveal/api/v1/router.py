"""Aggregates every v1 route module. Mounted in main.py under settings.api_v1_prefix."""

from fastapi import APIRouter

from riskreveal.api.v1.routes import assets, auth, findings, scans
from riskreveal.core.exceptions import PROBLEM_RESPONSES

# Every API route may answer with the RFC 9457 problem shape; document it once, here, so
# non-API routes such as /healthz do not claim errors they cannot return.
api_router = APIRouter(responses=PROBLEM_RESPONSES)
api_router.include_router(auth.router)
api_router.include_router(scans.router)
api_router.include_router(findings.router)
api_router.include_router(assets.router)
