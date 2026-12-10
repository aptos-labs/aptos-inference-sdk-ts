"""The prompt-cache secret, with the same rules as `packages/sdk/src/cache-secret.ts`.

The router uses the secret to keep the prompt cache of one user apart from other users.
"""

from __future__ import annotations

import json
import os
import secrets
from collections.abc import Mapping
from pathlib import Path

from ._config import CACHE_SECRET_ENV

FIELD = "user_cache_secret"
PATHS = ("/chat/completions", "/completions", "/responses")


def resolve_cache_secret(
    explicit: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    home: Path | None = None,
) -> str:
    """Return the explicit value, then the environment value, then the value in the home file.

    Makes the home file when it is missing. Returns an empty string when that fails.
    """
    if explicit:
        return explicit
    env = os.environ if environ is None else environ
    from_env = env.get(CACHE_SECRET_ENV, "")
    if from_env:
        return from_env
    try:
        directory = (Path.home() if home is None else home) / ".aptos-inference"
        path = directory / "user_cache_secret"
        try:
            existing = _read_regular_file(path).strip()
            if existing:
                return existing
        except OSError:
            pass
        directory.mkdir(parents=True, exist_ok=True)
        secret = secrets.token_hex(32)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(temporary, flags, 0o600)
        try:
            _write_all(fd, f"{secret}\n".encode())
        finally:
            os.close(fd)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        return secret
    except Exception:
        return ""


def _read_regular_file(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as handle:
        return handle.read().decode("utf-8", errors="replace")


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def inject_cache_secret(body: str, pathname: str, secret: str) -> str | None:
    """Add `user_cache_secret` to a JSON object body. Returns None when the body stays as it is."""
    if secret == "" or not any(pathname.endswith(path) for path in PATHS):
        return None
    try:
        parsed = json.loads(body, parse_constant=_reject_constant)
    except ValueError:
        return None
    if not isinstance(parsed, dict) or FIELD in parsed:
        return None
    end = body.rfind("}")
    if end < 0:
        return None
    field = f"{json.dumps(FIELD)}:{json.dumps(secret, ensure_ascii=False)}"
    separator = "," if parsed else ""
    return body[:end] + separator + field + body[end:]


def _reject_constant(name: str) -> object:
    raise ValueError(f"{name} is not JSON")
