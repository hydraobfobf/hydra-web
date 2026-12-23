"""Typed configuration loaded from config.toml.

This project intentionally does not read environment variables: every
setting, including secrets, lives in config.toml.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path


class ConfigError(RuntimeError):
    """Raised when config.toml is missing or invalid."""


PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class ServerConfig:
    host: str
    port: int


@dataclass(frozen=True)
class DatabaseConfig:
    path: str


@dataclass(frozen=True)
class AdminConfig:
    password_hash: str


@dataclass(frozen=True)
class ObfuscatorConfig:
    executable: str
    macos_executable: str
    bin_dir: str
    macos_bin_dir: str
    timeout_seconds: int
    max_script_bytes: int
    max_concurrency: int


@dataclass(frozen=True)
class RateLimitConfig:
    obfuscate_per_minute: int
    invalid_key_per_minute: int
    admin_attempts_per_5_minutes: int


@dataclass(frozen=True)
class AppConfig:
    server: ServerConfig
    database: DatabaseConfig
    admin: AdminConfig
    obfuscator: ObfuscatorConfig
    rate_limit: RateLimitConfig
    project_root: Path = PROJECT_ROOT


def _section(data: dict, name: str) -> dict:
    value = data.get(name)
    if not isinstance(value, dict):
        raise ConfigError(f"missing [{name}] section")
    return value


def _str(section: dict, name: str, where: str) -> str:
    value = section.get(name)
    if not isinstance(value, str):
        raise ConfigError(f"{where}.{name} must be a string")
    return value


def _non_empty_str(section: dict, name: str, where: str) -> str:
    value = _str(section, name, where)
    if not value.strip():
        raise ConfigError(f"{where}.{name} must not be empty")
    return value


def _int(section: dict, name: str, where: str, minimum: int, maximum: int) -> int:
    value = section.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where}.{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ConfigError(f"{where}.{name} must be between {minimum} and {maximum}")
    return value


def load_config(path: str | Path | None = None) -> AppConfig:
    config_path = Path(path) if path is not None else PROJECT_ROOT / "config.toml"
    try:
        with config_path.open("rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {config_path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {config_path}: {exc}") from exc

    server = _section(data, "server")
    database = _section(data, "database")
    admin = _section(data, "admin")
    obfuscator = _section(data, "obfuscator")
    rate_limit = _section(data, "rate_limit")

    password_hash = _non_empty_str(admin, "password_hash", "admin")
    if not password_hash.startswith("scrypt$"):
        raise ConfigError(
            "admin.password_hash must be a scrypt hash "
            "(generate one with: python -m app.hashing password)"
        )

    return AppConfig(
        server=ServerConfig(
            host=_non_empty_str(server, "host", "server"),
            port=_int(server, "port", "server", 1, 65535),
        ),
        database=DatabaseConfig(path=_non_empty_str(database, "path", "database")),
        admin=AdminConfig(password_hash=password_hash),
        obfuscator=ObfuscatorConfig(
            executable=_non_empty_str(obfuscator, "executable", "obfuscator"),
            macos_executable=_str(obfuscator, "macos_executable", "obfuscator"),
            bin_dir=_non_empty_str(obfuscator, "bin_dir", "obfuscator"),
            macos_bin_dir=_str(obfuscator, "macos_bin_dir", "obfuscator"),
            timeout_seconds=_int(obfuscator, "timeout_seconds", "obfuscator", 1, 600),
            max_script_bytes=_int(
                obfuscator, "max_script_bytes", "obfuscator", 1024, 16 * 1024 * 1024
            ),
            max_concurrency=_int(obfuscator, "max_concurrency", "obfuscator", 1, 16),
        ),
        rate_limit=RateLimitConfig(
            obfuscate_per_minute=_int(
                rate_limit, "obfuscate_per_minute", "rate_limit", 1, 10000
            ),
            invalid_key_per_minute=_int(
                rate_limit, "invalid_key_per_minute", "rate_limit", 1, 100000
            ),
            admin_attempts_per_5_minutes=_int(
                rate_limit, "admin_attempts_per_5_minutes", "rate_limit", 1, 10000
            ),
        ),
    )
