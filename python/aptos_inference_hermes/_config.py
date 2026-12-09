"""Plugin settings: the router URL, the release repository and the accepted releases."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from ._errors import ConfigError

# The same router and repository as DEFAULT_ENCLAVE and DEFAULT_REPO in packages/sdk.
DEFAULT_BASE_URL = "https://router.inference.aptoslabs.com/v1"
DEFAULT_REPO = "aptos-labs/confidential-model-router"
API_PATH = "/v1"

API_KEY_ENV = "APTOS_INFERENCE_API_KEY"
BASE_URL_ENV = "APTOS_INFERENCE_BASE_URL"
CONFIG_REPO_ENV = "APTOS_INFERENCE_CONFIG_REPO"
RELEASE_DIGESTS_ENV = "APTOS_INFERENCE_RELEASE_DIGESTS"
VISION_MODEL_ENV = "APTOS_INFERENCE_VISION_MODEL"
CACHE_SECRET_ENV = "APTOS_INFERENCE_USER_CACHE_SECRET"  # noqa: S105

_DIGEST = re.compile(r"[0-9a-fA-F]{64}")
_HOST = re.compile(r"[a-z0-9.-]+|[0-9a-f:.]+")


@dataclass(frozen=True)
class Router:
    """One router and the releases that the plugin accepts from it."""

    host: str
    port: int
    repo: str
    tag: str | None
    release_digests: tuple[str, ...] | None

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"https://{host}" if self.port == 443 else f"https://{host}:{self.port}"

    @property
    def base_url(self) -> str:
        return self.origin + API_PATH


def parse_base_url(value: str) -> tuple[str, int]:
    """Return the host and port of an `https://host[:port]/v1` URL."""
    parts = urlsplit(value.strip())
    if parts.scheme != "https":
        raise ConfigError("the router URL must use https")
    if "@" in parts.netloc:
        raise ConfigError("the router URL must not carry user info")
    if parts.query or parts.fragment:
        raise ConfigError("the router URL must not have a query or a fragment")
    if parts.path.rstrip("/") not in ("", API_PATH):
        raise ConfigError(f"the router URL path must be {API_PATH}")
    host = parts.hostname
    if not host or not _HOST.fullmatch(host):
        raise ConfigError("the router URL has no valid host")
    try:
        port = parts.port
    except ValueError as error:
        raise ConfigError("the router URL has no valid port") from error
    return host, port or 443


def parse_config_repo(value: str) -> tuple[str, str | None]:
    """Split `owner/repo@tag` at the last `@`, as the SDK does."""
    at = value.rfind("@")
    if at < 0:
        return value, None
    tag = value[at + 1 :]
    if tag == "":
        raise ConfigError("configRepo tag is empty")
    return value[:at], tag


def parse_release_digests(value: str) -> tuple[str, ...]:
    """Parse a list of release digests, separated by commas or white space."""
    items = [item for item in re.split(r"[\s,]+", value) if item]
    if not items:
        raise ConfigError("the release digest list is empty")
    digests: list[str] = []
    for item in items:
        if not _DIGEST.fullmatch(item):
            raise ConfigError("a release digest must be 64 hexadecimal characters")
        digest = item.lower()
        if digest not in digests:
            digests.append(digest)
    return tuple(digests)


def router_for(base_url: str, environ: Mapping[str, str] | None = None) -> Router:
    """Build the router settings for a base URL from the plugin environment variables."""
    env = os.environ if environ is None else environ
    host, port = parse_base_url(base_url)
    repo, tag = parse_config_repo(env.get(CONFIG_REPO_ENV, "").strip() or DEFAULT_REPO)
    digests_text = env.get(RELEASE_DIGESTS_ENV, "").strip()
    digests = parse_release_digests(digests_text) if digests_text else None
    return Router(host=host, port=port, repo=repo, tag=tag, release_digests=digests)


def default_base_url(environ: Mapping[str, str] | None = None) -> str:
    """Return the base URL from `APTOS_INFERENCE_BASE_URL`, or the SDK default."""
    env = os.environ if environ is None else environ
    value = env.get(BASE_URL_ENV, "").strip()
    if not value:
        return DEFAULT_BASE_URL
    host, port = parse_base_url(value)
    return Router(host=host, port=port, repo="", tag=None, release_digests=None).base_url
