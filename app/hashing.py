"""Hashing helpers for API keys and the admin password.

API keys are high-entropy random tokens, so a fast SHA-256 hash is
appropriate for storage. The admin password is human-chosen, so it is
hashed with scrypt (memory-hard, part of the standard library).
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import secrets
import sys

API_KEY_PREFIX = "hydra_sk_"

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32

# Bounds for values parsed back out of a stored hash, so a malformed or
# hostile hash can never make verification allocate absurd resources.
_MAX_SCRYPT_N = 1 << 20
_MAX_SCRYPT_R = 32
_MAX_SCRYPT_P = 16

_MIN_PASSWORD_LENGTH = 12


def generate_api_key() -> tuple[str, str, str]:
    """Return ``(plaintext_key, sha256_hex, display_prefix)``.

    The plaintext key is shown to the caller exactly once and never stored.
    """
    key = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return key, hash_api_key(key), key[:16]


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n_raw, r_raw, p_raw, salt_raw, digest_raw = encoded.split("$")
        if scheme != "scrypt":
            return False
        n, r, p = int(n_raw), int(r_raw), int(p_raw)
        salt = bytes.fromhex(salt_raw)
        expected = bytes.fromhex(digest_raw)
        if not (2 <= n <= _MAX_SCRYPT_N) or n & (n - 1):
            return False
        if not (1 <= r <= _MAX_SCRYPT_R) or not (1 <= p <= _MAX_SCRYPT_P):
            return False
        if not salt or not expected:
            return False
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] != "password":
        print("usage: python -m app.hashing password", file=sys.stderr)
        return 2

    first = getpass.getpass("New admin password: ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    if len(first) < _MIN_PASSWORD_LENGTH:
        print(f"Use at least {_MIN_PASSWORD_LENGTH} characters.", file=sys.stderr)
        return 1

    print(hash_password(first))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
