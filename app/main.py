"""HTTP API for the HYDRA obfuscator."""

from __future__ import annotations

import hashlib
import logging
import sys
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .auth import require_admin, require_api_key
from .config import AppConfig
from .db import Database
from .hashing import generate_api_key
from .middleware import BodyLimitMiddleware, SecurityHeadersMiddleware
from .models import (
    CreateKeyRequest,
    CreateKeyResponse,
    KeyInfo,
    ObfuscateRequest,
    ObfuscateResponse,
)
from .obfuscator import (
    ObfuscationError,
    ObfuscationTimeout,
    Obfuscator,
    ObfuscatorBusy,
    resolve_bin_dir,
    resolve_executable,
)
from .ratelimit import SlidingWindowLimiter

log = logging.getLogger("hydra.web")

VERSION = "1.1.0"
_REQUIRED_LUAU_TOOLS = ("luau", "luau-ast", "luau-compile")


def _resolve_path(path: str, root: Path) -> Path:
    candidate = Path(path)
    return candidate if candidate.is_absolute() else root / candidate


def _key_info(row) -> KeyInfo:
    return KeyInfo(
        id=row["id"],
        name=row["name"],
        prefix=row["key_prefix"],
        created_at=row["created_at"],
        last_used_at=row["last_used_at"],
        revoked_at=row["revoked_at"],
    )


def create_app(config: AppConfig) -> FastAPI:
    root = config.project_root
    database = Database(_resolve_path(config.database.path, root))
    obfuscator = Obfuscator(
        executable=resolve_executable(
            config.obfuscator.executable, config.obfuscator.macos_executable, root
        ),
        bin_dir=resolve_bin_dir(
            config.obfuscator.bin_dir, config.obfuscator.macos_bin_dir, root
        ),
        timeout_seconds=config.obfuscator.timeout_seconds,
        max_concurrency=config.obfuscator.max_concurrency,
    )
    max_body_bytes = config.obfuscator.max_script_bytes + 64 * 1024

    app = FastAPI(
        title="HYDRA Obfuscation API",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.config = config
    app.state.db = database
    app.state.obfuscator = obfuscator
    app.state.obfuscate_limiter = SlidingWindowLimiter(
        config.rate_limit.obfuscate_per_minute, 60
    )
    app.state.invalid_key_limiter = SlidingWindowLimiter(
        config.rate_limit.invalid_key_per_minute, 60
    )
    app.state.invalid_key_global = SlidingWindowLimiter(
        config.rate_limit.invalid_key_per_minute * 10, 60
    )
    app.state.admin_limiter = SlidingWindowLimiter(
        config.rate_limit.admin_attempts_per_5_minutes, 300
    )
    app.state.admin_global = SlidingWindowLimiter(
        config.rate_limit.admin_attempts_per_5_minutes * 10, 300
    )

    app.add_middleware(BodyLimitMiddleware, max_bytes=max_body_bytes)
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": "Invalid request body"})

    @app.exception_handler(Exception)
    async def _unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        log.exception("Unhandled error while serving %s", request.url.path)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": VERSION}

    @app.post("/api/v1/obfuscate", response_model=ObfuscateResponse)
    def obfuscate(
        payload: ObfuscateRequest,
        request: Request,
        api_key=Depends(require_api_key),
    ) -> ObfuscateResponse:
        state = request.app.state
        if not state.obfuscate_limiter.allow(str(api_key["id"])):
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded",
                headers={"Retry-After": "60"},
            )

        script_bytes = payload.script.encode("utf-8")
        if len(script_bytes) > config.obfuscator.max_script_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Script is larger than {config.obfuscator.max_script_bytes} bytes",
            )

        script_sha256 = hashlib.sha256(script_bytes).hexdigest()
        try:
            code, duration_ms = obfuscator.obfuscate(payload.script)
        except ObfuscatorBusy:
            raise HTTPException(
                status_code=503,
                detail="Obfuscator is busy, retry shortly",
                headers={"Retry-After": "5"},
            ) from None
        except ObfuscationTimeout:
            database.record_job(
                api_key["id"],
                script_sha256,
                len(script_bytes),
                0,
                config.obfuscator.timeout_seconds * 1000,
                "timeout",
            )
            raise HTTPException(status_code=504, detail="Obfuscation timed out") from None
        except ObfuscationError as exc:
            database.record_job(
                api_key["id"], script_sha256, len(script_bytes), 0, 0, "failed"
            )
            raise HTTPException(
                status_code=422,
                detail=f"The script could not be obfuscated: {exc.reason}",
            ) from None

        job_id = database.record_job(
            api_key["id"],
            script_sha256,
            len(script_bytes),
            len(code.encode("utf-8")),
            duration_ms,
            "ok",
        )
        return ObfuscateResponse(job_id=job_id, code=code, duration_ms=duration_ms)

    @app.post(
        "/admin/keys",
        response_model=CreateKeyResponse,
        status_code=201,
        dependencies=[Depends(require_admin)],
    )
    def create_key(payload: CreateKeyRequest, request: Request) -> CreateKeyResponse:
        key, key_hash, prefix = generate_api_key()
        row = request.app.state.db.create_api_key(payload.name, key_hash, prefix)
        return CreateKeyResponse(
            id=row["id"],
            name=row["name"],
            key=key,
            prefix=row["key_prefix"],
            created_at=row["created_at"],
        )

    @app.get(
        "/admin/keys",
        response_model=list[KeyInfo],
        dependencies=[Depends(require_admin)],
    )
    def list_keys(request: Request) -> list[KeyInfo]:
        return [_key_info(row) for row in request.app.state.db.list_api_keys()]

    @app.delete("/admin/keys/{key_id}", dependencies=[Depends(require_admin)])
    def revoke_key(key_id: int, request: Request) -> dict[str, object]:
        if not request.app.state.db.revoke_api_key(key_id):
            raise HTTPException(
                status_code=404, detail="API key not found or already revoked"
            )
        return {"revoked": True, "id": key_id}

    @app.get("/admin/diagnostics", dependencies=[Depends(require_admin)])
    def diagnostics(request: Request) -> dict[str, object]:
        executable = obfuscator.executable
        bin_dir = obfuscator.bin_dir
        tools: dict[str, bool] = {}
        if bin_dir is not None:
            tools = {name: (bin_dir / name).is_file() for name in _REQUIRED_LUAU_TOOLS}
        return {
            "version": VERSION,
            "platform": sys.platform,
            "executable": str(executable),
            "executable_exists": executable.is_file(),
            "bin_dir": str(bin_dir) if bin_dir is not None else None,
            "bin_dir_tools": tools,
            "test_obfuscation": obfuscator.diagnose(),
        }

    return app
