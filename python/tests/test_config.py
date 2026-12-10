from __future__ import annotations

import pytest

from aptos_inference_hermes._config import (
    DEFAULT_BASE_URL,
    DEFAULT_REPO,
    Router,
    default_base_url,
    parse_base_url,
    parse_config_repo,
    parse_release_digests,
    router_for,
)
from aptos_inference_hermes._errors import ConfigError


@pytest.mark.parametrize(
    ("value", "host", "port"),
    [
        ("https://router.example/v1", "router.example", 443),
        ("https://router.example/v1/", "router.example", 443),
        ("https://router.example", "router.example", 443),
        ("https://router.example/", "router.example", 443),
        ("https://Router.Example:8443/v1", "router.example", 8443),
        ("https://127.0.0.1:9448/v1", "127.0.0.1", 9448),
        ("https://[::1]:8443/v1", "::1", 8443),
        ("  https://router.example/v1  ", "router.example", 443),
    ],
)
def test_parse_base_url_accepts(value: str, host: str, port: int) -> None:
    assert parse_base_url(value) == (host, port)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("http://router.example/v1", "https"),
        ("router.example/v1", "https"),
        ("https://user@router.example/v1", "user info"),
        ("https://user:pass@router.example/v1", "user info"),
        ("https://router.example/v1?x=1", "query"),
        ("https://router.example/v1#top", "fragment"),
        ("https://router.example/v2", "path"),
        ("https://router.example/v1/chat", "path"),
        ("https:///v1", "host"),
        ("https://router_example/v1", "host"),
        ("https://router.example:99999/v1", "port"),
    ],
)
def test_parse_base_url_rejects(value: str, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_base_url(value)


def test_router_origin_and_base_url() -> None:
    assert Router("router.example", 443, "o/r", None, None).origin == "https://router.example"
    assert Router("router.example", 443, "o/r", None, None).base_url == (
        "https://router.example/v1"
    )
    assert Router("router.example", 8443, "o/r", None, None).origin == (
        "https://router.example:8443"
    )
    assert Router("::1", 8443, "o/r", None, None).origin == "https://[::1]:8443"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("aptos-labs/router", ("aptos-labs/router", None)),
        ("aptos-labs/router@v0.0.175-aptos.10", ("aptos-labs/router", "v0.0.175-aptos.10")),
        ("a@b/router@v1", ("a@b/router", "v1")),
    ],
)
def test_parse_config_repo(value: str, expected: tuple[str, str | None]) -> None:
    assert parse_config_repo(value) == expected


def test_parse_config_repo_rejects_an_empty_tag() -> None:
    with pytest.raises(ConfigError, match="tag is empty"):
        parse_config_repo("aptos-labs/router@")


def test_parse_release_digests() -> None:
    a, b = "ab" * 32, "CD" * 32
    assert parse_release_digests(a) == (a,)
    assert parse_release_digests(f"{a},{b}") == (a, b.lower())
    assert parse_release_digests(f" {a} , {b}\n{a} ") == (a, b.lower())


@pytest.mark.parametrize("value", ["", " , ", "ab" * 31, "zz" * 32, "ab" * 33])
def test_parse_release_digests_rejects(value: str) -> None:
    with pytest.raises(ConfigError):
        parse_release_digests(value)


def test_router_for_defaults() -> None:
    router = router_for("https://router.example/v1", {})
    assert router == Router("router.example", 443, DEFAULT_REPO, None, None)


def test_router_for_reads_the_environment() -> None:
    digest = "ab" * 32
    router = router_for(
        "https://router.example/v1",
        {
            "APTOS_INFERENCE_CONFIG_REPO": "aptos-labs/other@v2",
            "APTOS_INFERENCE_RELEASE_DIGESTS": digest.upper(),
        },
    )
    assert router == Router("router.example", 443, "aptos-labs/other", "v2", (digest,))


def test_router_for_rejects_bad_settings() -> None:
    with pytest.raises(ConfigError):
        router_for("https://router.example/v1", {"APTOS_INFERENCE_RELEASE_DIGESTS": "nope"})
    with pytest.raises(ConfigError):
        router_for("https://router.example/v1", {"APTOS_INFERENCE_CONFIG_REPO": "o/r@"})


def test_default_base_url() -> None:
    assert default_base_url({}) == DEFAULT_BASE_URL
    assert default_base_url({"APTOS_INFERENCE_BASE_URL": " "}) == DEFAULT_BASE_URL
    assert default_base_url({"APTOS_INFERENCE_BASE_URL": "https://r.example:9448"}) == (
        "https://r.example:9448/v1"
    )
    with pytest.raises(ConfigError):
        default_base_url({"APTOS_INFERENCE_BASE_URL": "http://r.example/v1"})


def test_default_is_the_sdk_default() -> None:
    from tests.conftest import REPO_ROOT

    source = (REPO_ROOT / "packages/sdk/src/secure-client.ts").read_text()
    origin = DEFAULT_BASE_URL.removesuffix("/v1")
    assert f'export const DEFAULT_ENCLAVE = "{origin}";' in source
    assert f'export const DEFAULT_REPO = "{DEFAULT_REPO}";' in source
