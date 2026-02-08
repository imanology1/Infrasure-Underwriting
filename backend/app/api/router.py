"""Convenience re-export of all API routers."""

from app.api.assessments import router as assessments_router
from app.api.auth import router as auth_router
from app.api.portfolio import router as portfolio_router

__all__ = ["auth_router", "assessments_router", "portfolio_router"]
