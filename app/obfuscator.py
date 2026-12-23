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


class ObfuscationTimeout(ObfuscationError):
    """The obfuscator took too long."""


class ObfuscatorBusy(ObfuscationError):
    """All obfuscation slots are in use."""


def resolve_executable(executable: str, macos_executable: str, project_root: Path) -> Path:
    def absolute(value: str) -> Path:
        path = Path(value)
        return path if path.is_absolute() else project_root / path

    if sys.platform == "darwin" and macos_executable:
        macos_path = absolute(macos_executable)
        if macos_path.is_file():
            return macos_path
    return absolute(executable)


class Obfuscator:
    def __init__(self, executable: Path, timeout_seconds: int, max_concurrency: int):
        if not executable.is_file():
            raise FileNotFoundError(f"HYDRA executable not found: {executable}")
        self._executable = executable
        self._timeout = timeout_seconds
        self._slots = threading.BoundedSemaphore(max_concurrency)
        # prlimit applies CPU/memory/file-size limits without relying on
        # preexec_fn, which is unsafe in a threaded server.
        self._prlimit = shutil.which("prlimit") if sys.platform.startswith("linux") else None

    @property
    def executable(self) -> Path:
        return self._executable

    def obfuscate(self, script: str) -> tuple[str, int]:
        """Return ``(obfuscated_code, duration_ms)``.

        Raises ObfuscatorBusy, ObfuscationTimeout or ObfuscationError.
        """
        if not self._slots.acquire(timeout=self._timeout):
            raise ObfuscatorBusy("all obfuscation slots are busy")
        started = time.monotonic()
        try:
            code = self._run(script)
            return code, int((time.monotonic() - started) * 1000)
        finally:
            self._slots.release()

    def _run(self, script: str) -> str:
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
            if self._prlimit:
                command = [
                    self._prlimit,
                    f"--cpu={self._timeout}",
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
                _, stderr = process.communicate(timeout=self._timeout)
            except subprocess.TimeoutExpired:
                self._kill(process)
                raise ObfuscationTimeout("the obfuscator timed out") from None

            if process.returncode != 0:
                log.warning(
                    "hydra exited with status %s: %s",
                    process.returncode,
                    stderr[:_MAX_STDERR_BYTES].decode("utf-8", "replace"),
                )
                raise ObfuscationError("the obfuscator failed")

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
