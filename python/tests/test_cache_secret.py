from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from aptos_inference_hermes._cache_secret import (
    FIELD,
    inject_cache_secret,
    resolve_cache_secret,
)


def secret_file(home: Path) -> Path:
    return home / ".aptos-inference" / "user_cache_secret"


def test_explicit_value_wins(tmp_path: Path) -> None:
    env = {"APTOS_INFERENCE_USER_CACHE_SECRET": "from-env"}
    assert resolve_cache_secret("explicit", environ=env, home=tmp_path) == "explicit"
    assert not secret_file(tmp_path).exists()


def test_environment_value_comes_next(tmp_path: Path) -> None:
    env = {"APTOS_INFERENCE_USER_CACHE_SECRET": "from-env"}
    assert resolve_cache_secret(None, environ=env, home=tmp_path) == "from-env"
    assert resolve_cache_secret("", environ=env, home=tmp_path) == "from-env"
    assert not secret_file(tmp_path).exists()


def test_reads_the_existing_file(tmp_path: Path) -> None:
    path = secret_file(tmp_path)
    path.parent.mkdir()
    path.write_text("  stored-secret \n")
    assert resolve_cache_secret(environ={}, home=tmp_path) == "stored-secret"


def test_makes_a_private_file_once(tmp_path: Path) -> None:
    first = resolve_cache_secret(environ={}, home=tmp_path)
    assert len(first) == 64
    int(first, 16)
    path = secret_file(tmp_path)
    assert path.read_text() == first + "\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert resolve_cache_secret(environ={}, home=tmp_path) == first
    assert list(path.parent.iterdir()) == [path]


def test_replaces_an_empty_file(tmp_path: Path) -> None:
    path = secret_file(tmp_path)
    path.parent.mkdir()
    path.write_text("\n")
    secret = resolve_cache_secret(environ={}, home=tmp_path)
    assert len(secret) == 64
    assert path.read_text() == secret + "\n"


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="needs O_NOFOLLOW")
def test_does_not_read_through_a_symbolic_link(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_text("secret-of-another-file")
    path = secret_file(tmp_path)
    path.parent.mkdir()
    path.symlink_to(target)
    secret = resolve_cache_secret(environ={}, home=tmp_path)
    assert secret != "secret-of-another-file"
    assert len(secret) == 64
    assert not path.is_symlink()
    assert target.read_text() == "secret-of-another-file"


def test_returns_empty_when_the_file_cannot_be_made(tmp_path: Path) -> None:
    blocker = tmp_path / ".aptos-inference"
    blocker.write_text("a file where the folder should be")
    assert resolve_cache_secret(environ={}, home=tmp_path) == ""


@pytest.mark.parametrize(
    "path", ["/v1/chat/completions", "/v1/completions", "/v1/responses", "/x/v1/responses"]
)
def test_injects_into_inference_paths(path: str) -> None:
    body = '{"model":"glm-5.3","messages":[]}'
    injected = inject_cache_secret(body, path, "s3cret")
    assert injected == '{"model":"glm-5.3","messages":[],"user_cache_secret":"s3cret"}'
    assert json.loads(injected)[FIELD] == "s3cret"


@pytest.mark.parametrize("path", ["/v1/models", "/v1/embeddings", "/v1/chat/completions/x"])
def test_leaves_other_paths(path: str) -> None:
    assert inject_cache_secret('{"model":"m"}', path, "s") is None


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        "[1, 2]",
        '"text"',
        "null",
        "42",
        '{"user_cache_secret":"mine"}',
        '{"a":NaN}',
        '{"a":Infinity}',
    ],
)
def test_leaves_bodies_that_are_not_plain_objects(body: str) -> None:
    assert inject_cache_secret(body, "/v1/chat/completions", "s") is None


def test_empty_secret_changes_nothing() -> None:
    assert inject_cache_secret('{"a":1}', "/v1/chat/completions", "") is None


def test_empty_object_gets_no_comma() -> None:
    assert inject_cache_secret("{}", "/v1/responses", "s") == '{"user_cache_secret":"s"}'


def test_inserts_before_the_last_brace() -> None:
    body = '{"a":{"b":"}"}}  \n'
    injected = inject_cache_secret(body, "/v1/responses", "s")
    assert injected == '{"a":{"b":"}"},"user_cache_secret":"s"}  \n'
    assert json.loads(injected) == {"a": {"b": "}"}, FIELD: "s"}


def test_escapes_the_secret_as_json() -> None:
    injected = inject_cache_secret('{"a":1}', "/v1/responses", 'q"\\é\n')
    assert injected is not None
    assert json.loads(injected)[FIELD] == 'q"\\é\n'
    assert '"q\\"\\\\é\\n"' in injected
