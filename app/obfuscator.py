"""Runs the HYDRA executable in a locked-down child process."""

from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

log = logging.getLogger("hydra.web.obfuscator")

_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
_MAX_STDERR_BYTES = 8 * 1024
_MAX_ADDRESS_SPACE = 1024 * 1024 * 1024  # 1 GiB
_MAX_FILE_BYTES = 32 * 1024 * 1024


class ObfuscationError(RuntimeError):
    """The obfuscator failed to process the script."""

    def __init__(self, message: str, reason: str = "the obfuscator failed"):
        super().__init__(message)
        self.reason = reason


class ObfuscationTimeout(ObfuscationError):
    """The obfuscator took too long."""

    def __init__(self, message: str):
        super().__init__(message, reason="the obfuscator timed out")


class ObfuscatorBusy(ObfuscationError):
    """All obfuscation slots are in use."""

    def __init__(self, message: str):
        super().__init__(message, reason="the obfuscator is busy")


# Fallback settings tried in order when an obfuscation attempt fails.
# The first entry is the normal (strong profile, default VM) build.
_ATTEMPTS: tuple[tuple[str, ...], ...] = (
    (),
    ("--profile", "base"),
    ("--profile", "base", "--virt-junk", "0"),
)

_REASON_PATTERNS: tuple[tuple[str, str], ...] = (
    ("requires the luau toolchain", "the Luau toolchain is missing on the server"),
    ("luau-ast failed", "the script is not valid Lua/Luau"),
    ("parse errors were encountered", "the script is not valid Lua/Luau"),
    ("payload too complex", "the script is too complex to obfuscate"),
    ("register budget", "the script is too complex to obfuscate"),
    ("panicked", "the obfuscator crashed on this script"),
)


def _classify(stderr: str, returncode: int) -> str:
    lowered = stderr.lower()
    for needle, reason in _REASON_PATTERNS:
        if needle in lowered:
            return reason
    if returncode < 0:
        return "the obfuscator was killed (resource limit)"
    return "the obfuscator failed"


_REQUIRED_TOOLS = ("luau", "luau-ast", "luau-compile")


def resolve_executable(executable: str, macos_executable: str, project_root: Path) -> Path:
    def absolute(value: str) -> Path:
        path = Path(value)
        return path if path.is_absolute() else project_root / path

    if sys.platform == "darwin" and macos_executable:
        macos_path = absolute(macos_executable)
        if macos_path.is_file():
            return macos_path
    return absolute(executable)


def resolve_bin_dir(bin_dir: str, macos_bin_dir: str, project_root: Path) -> Path | None:
    """Directory holding the Luau toolchain hydra needs, or None for its default search."""
    value = macos_bin_dir if sys.platform == "darwin" else bin_dir
    if not value:
        return None
    path = Path(value)
    return path if path.is_absolute() else project_root / path


class Obfuscator:
    def __init__(
        self,
        executable: Path,
        timeout_seconds: int,
        max_concurrency: int,
        bin_dir: Path | None = None,
    ):
        if not executable.is_file():
            raise FileNotFoundError(f"HYDRA executable not found: {executable}")
        if bin_dir is not None:
            if not bin_dir.is_dir():
                raise FileNotFoundError(f"Luau toolchain directory not found: {bin_dir}")
            missing = [name for name in _REQUIRED_TOOLS if not (bin_dir / name).is_file()]
            if missing:
                raise FileNotFoundError(
                    f"Luau toolchain directory {bin_dir} is missing: {', '.join(missing)}"
                )
        self._executable = executable
        self._bin_dir = bin_dir
        self._timeout = timeout_seconds
        self._slots = threading.BoundedSemaphore(max_concurrency)
        # prlimit applies CPU/memory/file-size limits without relying on
        # preexec_fn, which is unsafe in a threaded server.
        self._prlimit = shutil.which("prlimit") if sys.platform.startswith("linux") else None

    @property
    def executable(self) -> Path:
        return self._executable

    @property
    def bin_dir(self) -> Path | None:
        return self._bin_dir

    def obfuscate(self, script: str) -> tuple[str, int]:
        """Return ``(obfuscated_code, duration_ms)``.

        Tries progressively simpler HYDRA settings when a build fails.
        Raises ObfuscatorBusy, ObfuscationTimeout or ObfuscationError.
        """
        if not self._slots.acquire(timeout=self._timeout):
            raise ObfuscatorBusy("all obfuscation slots are busy")
        started = time.monotonic()
        deadline = started + self._timeout
        try:
            last_error: ObfuscationError | None = None
            for extra_args in _ATTEMPTS:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ObfuscationTimeout("the obfuscator timed out")
                try:
                    code = self._run(script, extra_args, remaining)
                    return code, int((time.monotonic() - started) * 1000)
                except ObfuscationTimeout:
                    raise
                except ObfuscationError as exc:
                    last_error = exc
                    # Retrying cannot help with these.
                    if exc.reason in (
                        "the script is not valid Lua/Luau",
                        "the Luau toolchain is missing on the server",
                    ):
                        break
            assert last_error is not None
            raise last_error
        finally:
            self._slots.release()

    def diagnose(self) -> dict[str, object]:
        """Run a tiny end-to-end obfuscation and report what happened."""
        started = time.monotonic()
        try:
            code, _ = self.obfuscate("print(1)")
        except ObfuscationError as exc:
            return {
                "ok": False,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "reason": exc.reason,
                "error": str(exc),
            }
        return {
            "ok": True,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "output_bytes": len(code),
        }

    def _run(self, script: str, extra_args: tuple[str, ...], timeout: float) -> str:
        with tempfile.TemporaryDirectory(prefix="hydra-web-") as tmp:
            tmp_dir = Path(tmp)
            source = tmp_dir / "input.lua"
            output = tmp_dir / "output.lua"
            source.write_text(script, encoding="utf-8")

            command = [
                str(self._executable),
                str(source),
                "-o",
                str(output),
                "--oneline",
                "--quiet",
            ]
            command += extra_args
            if self._bin_dir is not None:
                command += ["--bin-dir", str(self._bin_dir)]
            if self._prlimit:
                command = [
                    self._prlimit,
                    f"--cpu={max(1, int(timeout))}",
                    f"--as={_MAX_ADDRESS_SPACE}",
                    f"--fsize={_MAX_FILE_BYTES}",
                    "--nofile=256",
                    "--core=0",
                    "--",
                    *command,
                ]

            environment = {
                "PATH": os.defpath,
                "HOME": tmp,
                "TMPDIR": tmp,
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
            }

            process = subprocess.Popen(
                command,
                cwd=tmp,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                _, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                self._kill(process)
                raise ObfuscationTimeout("the obfuscator timed out") from None

            if process.returncode != 0:
                stderr_text = stderr[:_MAX_STDERR_BYTES].decode("utf-8", "replace")
                log.warning(
                    "hydra exited with status %s: %s",
                    process.returncode,
                    stderr_text,
                )
                raise ObfuscationError(
                    "the obfuscator failed", _classify(stderr_text, process.returncode)
                )

            if not output.is_file():
                raise ObfuscationError("the obfuscator produced no output")
            if output.stat().st_size > _MAX_OUTPUT_BYTES:
                raise ObfuscationError("the obfuscator output is too large")

            code = output.read_text(encoding="utf-8", errors="replace").strip()
            if not code:
                raise ObfuscationError("the obfuscator produced empty output")
            return code

    @staticmethod
    def _kill(process: subprocess.Popen) -> None:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            process.kill()
        try:
            process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
