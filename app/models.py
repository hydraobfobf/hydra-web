"""Request and response schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class ObfuscateRequest(BaseModel):
    script: str = Field(min_length=1, description="Lua/Luau source to obfuscate")


class ObfuscateResponse(BaseModel):
    job_id: int
    code: str
    duration_ms: int


class CreateKeyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("name must not contain control characters")
        return value


class CreateKeyResponse(BaseModel):
    id: int
    name: str
    key: str = Field(description="Shown exactly once; it is not stored")
    prefix: str
    created_at: str


class KeyInfo(BaseModel):
    id: int
    name: str
    prefix: str
    created_at: str
    last_used_at: str | None
    revoked_at: str | None
