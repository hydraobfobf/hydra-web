from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import load_config
from app.hashing import hash_password
from app.main import create_app
from app.obfuscator import Obfuscator, resolve_bin_dir

WEB_ROOT = Path(__file__).resolve().parents[1]
ADMIN_PASSWORD = "test-admin-password"
ADMIN_HEADERS = {"X-Admin-Password": ADMIN_PASSWORD}


def write_config(tmp_path: Path, **overrides: object) -> Path:
    values = {
        "obfuscate_per_minute": 100,
        "invalid_key_per_minute": 100,
        "admin_attempts_per_5_minutes": 100,
    }
    values.update(overrides)
    config = tmp_path / "config.toml"
    config.write_text(
        f"""
[server]
host = "127.0.0.1"
port = 10000

[database]
path = "{(tmp_path / 'test.db').as_posix()}"

[admin]
password_hash = "{hash_password(ADMIN_PASSWORD, salt=b'0123456789abcdef')}"

[obfuscator]
executable = "{(WEB_ROOT / 'executable' / 'hydra-macos').as_posix()}"
macos_executable = ""
bin_dir = "{(WEB_ROOT / 'executable' / 'linux').as_posix()}"
macos_bin_dir = ""
timeout_seconds = 30
max_script_bytes = 4096
max_concurrency = 2

[rate_limit]
obfuscate_per_minute = {values["obfuscate_per_minute"]}
invalid_key_per_minute = {values["invalid_key_per_minute"]}
admin_attempts_per_5_minutes = {values["admin_attempts_per_5_minutes"]}
""",
        encoding="utf-8",
    )
    return config


@pytest.fixture()
def client(tmp_path: Path):
    app = create_app(load_config(write_config(tmp_path)))
    with TestClient(app) as test_client:
        yield test_client


def create_key(client: TestClient, name: str = "test-key") -> dict:
    response = client.post("/admin/keys", headers=ADMIN_HEADERS, json={"name": name})
    assert response.status_code == 201, response.text
    return response.json()


def test_health_and_security_headers(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["version"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"


def test_invalid_script_reports_reason(client: TestClient) -> None:
    created = create_key(client)
    response = client.post(
        "/api/v1/obfuscate",
        headers={"X-API-Key": created["key"]},
        json={"script": "local = = ="},
    )
    assert response.status_code == 422
    assert "not valid Lua/Luau" in response.json()["detail"]


def test_diagnostics_requires_admin_and_reports_status(client: TestClient) -> None:
    assert client.get("/admin/diagnostics").status_code == 401
    response = client.get("/admin/diagnostics", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert body["executable_exists"] is True
    assert body["test_obfuscation"]["ok"] is True


def test_obfuscate_requires_api_key(client: TestClient) -> None:
    response = client.post("/api/v1/obfuscate", json={"script": "print(1)"})
    assert response.status_code == 401


def test_admin_requires_correct_password(client: TestClient) -> None:
    assert client.post("/admin/keys", json={"name": "x"}).status_code == 401
    wrong = client.post(
        "/admin/keys", headers={"X-Admin-Password": "nope"}, json={"name": "x"}
    )
    assert wrong.status_code == 401


def test_create_obfuscate_list_revoke_flow(client: TestClient, tmp_path: Path) -> None:
    created = create_key(client)
    key = created["key"]
    assert key.startswith("hydra_sk_")
    assert created["prefix"] == key[:16]

    listed = client.get("/admin/keys", headers=ADMIN_HEADERS)
    assert listed.status_code == 200
    entries = listed.json()
    assert len(entries) == 1
    assert entries[0]["prefix"] == created["prefix"]
    assert "key" not in entries[0]

    response = client.post(
        "/api/v1/obfuscate",
        headers={"X-API-Key": key},
        json={"script": "local x = 1\nprint(x + 2)"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["code"]
    assert "\n" not in body["code"]  # --oneline
    assert body["duration_ms"] >= 0
    assert body["job_id"] >= 1

    revoked = client.delete(f"/admin/keys/{created['id']}", headers=ADMIN_HEADERS)
    assert revoked.status_code == 200

    after = client.post(
        "/api/v1/obfuscate",
        headers={"X-API-Key": key},
        json={"script": "print(1)"},
    )
    assert after.status_code == 401


def test_api_keys_are_hashed_in_database(client: TestClient, tmp_path: Path) -> None:
    created = create_key(client)
    connection = sqlite3.connect(tmp_path / "test.db")
    try:
        rows = connection.execute("SELECT key_hash, key_prefix FROM api_keys").fetchall()
    finally:
        connection.close()
    assert len(rows) == 1
    key_hash, prefix = rows[0]
    assert created["key"] not in key_hash
    assert len(key_hash) == 64
    assert prefix == created["prefix"]


def test_oversized_script_is_rejected(client: TestClient) -> None:
    created = create_key(client)
    response = client.post(
        "/api/v1/obfuscate",
        headers={"X-API-Key": created["key"]},
        json={"script": "a" * 4097},
    )
    assert response.status_code == 413


def test_oversized_body_is_rejected(client: TestClient) -> None:
    created = create_key(client)
    response = client.post(
        "/api/v1/obfuscate",
        headers={"X-API-Key": created["key"]},
        json={"script": "a" * (4096 + 64 * 1024 + 1)},
    )
    assert response.status_code == 413


def test_invalid_json_returns_generic_error(client: TestClient) -> None:
    created = create_key(client)
    response = client.post(
        "/api/v1/obfuscate",
        headers={"X-API-Key": created["key"], "Content-Type": "application/json"},
        content=b"not json",
    )
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request body"}


def test_key_name_is_stored_literally(client: TestClient) -> None:
    name = "x'); DROP TABLE api_keys;--"
    created = create_key(client, name=name)
    listed = client.get("/admin/keys", headers=ADMIN_HEADERS).json()
    assert listed[0]["name"] == name
    assert listed[0]["id"] == created["id"]


def test_duplicate_or_unknown_revoke_returns_404(client: TestClient) -> None:
    created = create_key(client)
    assert client.delete(f"/admin/keys/{created['id']}", headers=ADMIN_HEADERS).status_code == 200
    assert client.delete(f"/admin/keys/{created['id']}", headers=ADMIN_HEADERS).status_code == 404
    assert client.delete("/admin/keys/99999", headers=ADMIN_HEADERS).status_code == 404


def test_obfuscate_rate_limit(tmp_path: Path) -> None:
    app = create_app(load_config(write_config(tmp_path, obfuscate_per_minute=1)))
    with TestClient(app) as client:
        created = create_key(client)
        headers = {"X-API-Key": created["key"]}
        first = client.post("/api/v1/obfuscate", headers=headers, json={"script": "print(1)"})
        second = client.post("/api/v1/obfuscate", headers=headers, json={"script": "print(2)"})
        assert first.status_code == 200
        assert second.status_code == 429


def test_admin_attempt_limit(tmp_path: Path) -> None:
    app = create_app(load_config(write_config(tmp_path, admin_attempts_per_5_minutes=2)))
    with TestClient(app) as client:
        wrong = {"X-Admin-Password": "nope"}
        assert client.post("/admin/keys", headers=wrong, json={"name": "a"}).status_code == 401
        assert client.post("/admin/keys", headers=wrong, json={"name": "a"}).status_code == 401
        blocked = client.post("/admin/keys", headers=ADMIN_HEADERS, json={"name": "a"})
        assert blocked.status_code == 429


def test_invalid_key_attempt_limit(tmp_path: Path) -> None:
    app = create_app(load_config(write_config(tmp_path, invalid_key_per_minute=2)))
    with TestClient(app) as client:
        bad = {"X-API-Key": "hydra_sk_" + "a" * 43}
        assert client.post("/api/v1/obfuscate", headers=bad, json={"script": "print(1)"}).status_code == 401
        assert client.post("/api/v1/obfuscate", headers=bad, json={"script": "print(1)"}).status_code == 401
        assert client.post("/api/v1/obfuscate", headers=bad, json={"script": "print(1)"}).status_code == 429


def test_bin_dir_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert resolve_bin_dir("executable/linux", "", WEB_ROOT) == WEB_ROOT / "executable" / "linux"
    monkeypatch.setattr(sys, "platform", "darwin")
    assert resolve_bin_dir("executable/linux", "", WEB_ROOT) is None
    assert (
        resolve_bin_dir("executable/linux", "executable/macos", WEB_ROOT)
        == WEB_ROOT / "executable" / "macos"
    )


def test_missing_bin_dir_fails_fast(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        Obfuscator(
            executable=WEB_ROOT / "executable" / "hydra-macos",
            bin_dir=tmp_path / "missing",
            timeout_seconds=10,
            max_concurrency=1,
        )


def test_obfuscation_retries_with_fallback(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.obfuscator import ObfuscationError, Obfuscator

    original = Obfuscator._run
    attempts: list[tuple[str, ...]] = []

    def flaky(self, script, extra_args, timeout):
        attempts.append(extra_args)
        if len(attempts) == 1:
            raise ObfuscationError("boom", "the obfuscator failed")
        return original(self, script, extra_args, timeout)

    monkeypatch.setattr(Obfuscator, "_run", flaky)
    created = create_key(client)
    response = client.post(
        "/api/v1/obfuscate",
        headers={"X-API-Key": created["key"]},
        json={"script": "print(1)"},
    )
    assert response.status_code == 200
    assert attempts == [(), ("--profile", "base")]
