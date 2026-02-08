"""Infrasure Internet Risk Intelligence Platform — FastAPI application."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import assessments, auth, copilot, portfolio, risk
from app.core.config import settings

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "Real-time internet infrastructure risk scoring and monitoring platform "
        "for cyber insurance underwriting. Provides on-demand resilience assessments, "
        "continuous portfolio monitoring, and API-driven automated underwriting."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS — allow the React frontend in development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Route registration
app.include_router(auth.router, prefix="/api/v1")
app.include_router(assessments.router, prefix="/api/v1")
app.include_router(portfolio.router, prefix="/api/v1")
app.include_router(risk.router, prefix="/api/v1")
app.include_router(copilot.router, prefix="/api/v1")


@app.get("/", tags=["Health"])
def root():
    return {
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "healthy",
    }


@app.get("/health", tags=["Health"])
def health_check():
    return {"status": "ok"}
