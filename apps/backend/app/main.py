import time
from uuid import uuid4
from collections.abc import Callable, Awaitable

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.db.seed import seed_demo
from app.db.session import Base, SessionLocal, engine
from app.models import entities  # noqa: F401


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()
    application = FastAPI(
        title="SentinelPyme API",
        version="0.1.0",
        description="API REST defensiva para inventario, riesgos, incidentes y evaluaciones autorizadas.",
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @application.middleware("http")
    async def request_context(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        request.state.request_id = request.headers.get("x-request-id", str(uuid4()))
        start = time.perf_counter()
        response = await call_next(request)
        response.headers["x-request-id"] = request.state.request_id
        response.headers["x-process-time-ms"] = str(round((time.perf_counter() - start) * 1000, 2))
        return response

    @application.exception_handler(Exception)
    async def unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "Error interno controlado.",
                    "details": {},
                    "request_id": getattr(request.state, "request_id", "unknown"),
                }
            },
        )

    application.include_router(api_router)
    return application


app = create_app()


@app.on_event("startup")
def startup() -> None:
    """Create local schema and seed demo data for MVP execution."""
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_demo(db)
