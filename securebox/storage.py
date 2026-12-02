from __future__ import annotations

import os
import re
import tempfile

from .config import Settings

_KEY_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f-]{27}$")


class PrivateObjectStore:
    """Private local object storage."""

    def __init__(self, settings: Settings):
        self.settings = settings
        settings.object_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(settings.object_dir, 0o700)

    def check_health(self) -> None:
        """Perform a bounded storage probe for the background readiness cache."""
        if not self.settings.object_dir.is_dir() or not os.access(self.settings.object_dir, os.R_OK | os.W_OK):
            raise OSError("Local object storage is unavailable")

    @staticmethod
    def _check_key(key: str) -> None:
        if not _KEY_RE.fullmatch(key):
            raise ValueError("Invalid object key")

    def put(self, key: str, data: bytes) -> None:
        self._check_key(key)
        target = self.settings.object_dir / key
        fd, temporary = tempfile.mkstemp(prefix=".tmp-", dir=self.settings.object_dir)
        try:
            with os.fdopen(fd, "wb") as stream:
                if os.name == "posix":
                    os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

    def get(self, key: str) -> bytes:
        self._check_key(key)
        return (self.settings.object_dir / key).read_bytes()

    def delete(self, key: str) -> None:
        self._check_key(key)
        try:
            (self.settings.object_dir / key).unlink()
        except FileNotFoundError:
            pass
