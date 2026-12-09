"""Shared fixtures: a clean environment, a test CA, and the local router."""

from __future__ import annotations

import os
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from aptos_inference_hermes import _client
from aptos_inference_hermes._session import RouterSession
from tests.fake_router import FakeRouter, FakeVerifier, Pki

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """No test reads a real key, a real home folder, or a proxy setting of the developer."""
    for name in list(os.environ):
        if name.startswith(("APTOS_INFERENCE_", "OPENAI_")) or name.lower().endswith("_proxy"):
            monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    _client.reset()
    yield
    _client.reset()


LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}


@pytest.fixture(autouse=True)
def no_outside_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any name lookup of a host that is not this machine, so no test reaches the router."""
    real_getaddrinfo = socket.getaddrinfo

    def local_only(host: Any, *args: Any, **kwargs: Any) -> Any:
        name = host.decode() if isinstance(host, bytes) else host
        if name not in LOCAL_HOSTS:
            raise OSError(f"tests must not connect to {name}")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", local_only)


@pytest.fixture(scope="session")
def pki() -> Pki:
    return Pki()


@pytest.fixture
def fake_router(pki: Pki) -> Iterator[FakeRouter]:
    router = FakeRouter(pki=pki, leaf=pki.issue())
    yield router
    router.close()


@pytest.fixture
def verifier() -> FakeVerifier:
    return FakeVerifier()


@pytest.fixture
def session(fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier) -> RouterSession:
    return RouterSession(fake_router.config(), context_factory=pki.client_context, verify=verifier)
