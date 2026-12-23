"""Authentication dependencies for the API and admin routes."""

from __future__ import annotations

import sqlite3

from fastapi import Header, HTTPException, Request

from .hashing import hash_api_key, verify_password

_MAX_HEADER_LENGTH = 512


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _too_many(retry_after: str) -> HTTPException:
    return HTTPException(
        status_code=429,
        detail="Too many requests",
        headers={"Retry-After": retry_after},
    )


def require_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> sqlite3.Row:
    state = request.app.state
    if not x_api_key or len(x_api_key) > _MAX_HEADER_LENGTH:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    row = state.db.find_active_key(hash_api_key(x_api_key))
    if row is None:
        if not state.invalid_key_limiter.allow(_client_ip(request)) or not state.invalid_key_global.allow(
            "global"
        ):
            raise _too_many("60")
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    state.db.touch_api_key(row["id"])
    return row


def require_admin(
    request: Request,
    x_admin_password: str | None = Header(default=None, alias="X-Admin-Password"),
) -> None:
    state = request.app.state
    if not state.admin_limiter.allow(_client_ip(request)) or not state.admin_global.allow("global"):
        raise _too_many("300")

    if (
        not x_admin_password
        or len(x_admin_password) > _MAX_HEADER_LENGTH
        or not verify_password(x_admin_password, state.config.admin.password_hash)
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid admin password",
            headers={"WWW-Authenticate": "Password"},
        )
