"""A local HTTPS server that acts as the router, with test certificates and a fake verifier.

The fake attestation document is JSON: the nonce from the query, the SPKI hash that the
document claims, and the release fields. `FakeVerifier` checks the nonce and returns the
claimed key as the attested key, so the tests can drive the transport rules without a TDX quote.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from aptos_inference_hermes._config import Router

HOST = "127.0.0.1"
TAG = "v0.0.1-test"
DIGEST = "ab" * 32


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


@dataclass
class Leaf:
    cert_pem: bytes
    key_pem: bytes
    spki: str

    def server_context(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory() as directory:
            cert = Path(directory) / "cert.pem"
            key = Path(directory) / "key.pem"
            cert.write_bytes(self.cert_pem)
            key.write_bytes(self.key_pem)
            context.load_cert_chain(cert, key)
        return context


class Pki:
    """A test CA that issues server certificates."""

    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.UTC)
        self.cert = (
            x509.CertificateBuilder()
            .subject_name(_name("aptos-inference test CA"))
            .issuer_name(_name("aptos-inference test CA"))
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False
            )
            .sign(self.key, hashes.SHA256())
        )
        self.ca_pem = self.cert.public_bytes(serialization.Encoding.PEM)

    def issue(self, names: tuple[str, ...] = (HOST,)) -> Leaf:
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.UTC)
        alternatives: list[x509.GeneralName] = []
        for name in names:
            try:
                alternatives.append(x509.IPAddress(ipaddress.ip_address(name)))
            except ValueError:
                alternatives.append(x509.DNSName(name))
        cert = (
            x509.CertificateBuilder()
            .subject_name(_name(names[0]))
            .issuer_name(self.cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName(alternatives), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                critical=False,
            )
            .sign(self.key, hashes.SHA256())
        )
        spki = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return Leaf(
            cert_pem=cert.public_bytes(serialization.Encoding.PEM),
            key_pem=key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            spki=hashlib.sha256(spki).hexdigest(),
        )

    def client_context(self) -> ssl.SSLContext:
        return ssl.create_default_context(cadata=self.ca_pem.decode())


@dataclass
class Recorded:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: bytes


CHAT_RESPONSE = {
    "id": "chatcmpl-test",
    "object": "chat.completion",
    "created": 0,
    "model": "glm-5.3",
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "pong"},
            "finish_reason": "stop",
        }
    ],
    "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
}

MODELS_RESPONSE = {
    "object": "list",
    "data": [
        {"id": "glm-5.3", "object": "model", "multimodal": False},
        {"id": "vision-test", "object": "model", "multimodal": True},
    ],
}

Route = Callable[["FakeRouter", Recorded], tuple[int, dict[str, str], bytes]]


def _chunk(content: str, finish: str | None = None) -> bytes:
    chunk = {
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "glm-5.3",
        "choices": [{"index": 0, "delta": {"content": content}, "finish_reason": finish}],
    }
    return b"data: " + json.dumps(chunk).encode() + b"\n\n"


def chat_route(router: FakeRouter, request: Recorded) -> tuple[int, dict[str, str], bytes]:
    payload = json.loads(request.body or b"{}")
    if payload.get("stream"):
        body = _chunk("po") + _chunk("ng", "stop") + b"data: [DONE]\n\n"
        return 200, {"content-type": "text/event-stream"}, body
    return 200, {"content-type": "application/json"}, json.dumps(CHAT_RESPONSE).encode()


def models_route(router: FakeRouter, request: Recorded) -> tuple[int, dict[str, str], bytes]:
    return 200, {"content-type": "application/json"}, json.dumps(MODELS_RESPONSE).encode()


def attestation_route(router: FakeRouter, request: Recorded) -> tuple[int, dict[str, str], bytes]:
    if router.attestation_status != 200:
        return router.attestation_status, router.attestation_headers, b"{}"
    document = {
        "nonce": request.query.get("nonce", [""])[0],
        "spki": router.claimed_spki or router.leaf.spki,
        "tag": router.tag,
        "digest": router.digest,
        "padding": "x" * router.padding,
    }
    return 200, {"content-type": "application/json"}, json.dumps(document).encode()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _Server

    def _serve(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else b""
        parts = urlsplit(self.path)
        recorded = Recorded(
            method=self.command,
            path=parts.path,
            query=parse_qs(parts.query),
            headers={key.lower(): value for key, value in self.headers.items()},
            body=body,
        )
        router = self.server.router
        with router.lock:
            router.requests.append(recorded)
        route = router.routes.get((self.command, parts.path))
        if route is None:
            status, headers, payload = 404, {"content-type": "text/plain"}, b"not found"
        else:
            status, headers, payload = route(router, recorded)
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("content-length", str(len(payload)))
        if router.close_connections:
            self.send_header("connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _serve
    do_POST = _serve

    def log_message(self, format: str, *args: Any) -> None:
        return


class _Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    router: FakeRouter

    def get_request(self) -> tuple[socket.socket, Any]:
        sock, address = self.socket.accept()
        router = self.router
        with router.lock:
            router.connections += 1
            context = router.context
        return context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


@dataclass
class FakeRouter:
    """The local router. Swap `leaf` with `rotate()` to change the server key."""

    pki: Pki
    leaf: Leaf
    lock: threading.Lock = field(default_factory=threading.Lock)
    requests: list[Recorded] = field(default_factory=list)
    connections: int = 0
    routes: dict[tuple[str, str], Route] = field(default_factory=dict)
    attestation_status: int = 200
    attestation_headers: dict[str, str] = field(default_factory=dict)
    claimed_spki: str | None = None
    tag: str = TAG
    digest: str = DIGEST
    padding: int = 0
    close_connections: bool = False
    context: ssl.SSLContext = field(init=False)
    _server: _Server = field(init=False)
    _thread: threading.Thread = field(init=False)

    def __post_init__(self) -> None:
        self.context = self.leaf.server_context()
        self.routes.update(
            {
                ("GET", "/.well-known/tinfoil-attestation"): attestation_route,
                ("POST", "/v1/chat/completions"): chat_route,
                ("GET", "/v1/models"): models_route,
            }
        )
        self._server = _Server((HOST, 0), _Handler)
        self._server.router = self
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._thread.start()

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"https://{HOST}:{self.port}/v1"

    def config(self, **overrides: Any) -> Router:
        values: dict[str, Any] = {
            "host": HOST,
            "port": self.port,
            "repo": "aptos-labs/confidential-model-router",
            "tag": None,
            "release_digests": None,
        }
        values.update(overrides)
        return Router(**values)

    def rotate(self) -> Leaf:
        """Serve a new key on new connections."""
        leaf = self.pki.issue()
        with self.lock:
            self.leaf = leaf
            self.context = leaf.server_context()
        return leaf

    def api_requests(self) -> list[Recorded]:
        with self.lock:
            return [r for r in self.requests if r.path.startswith("/v1/")]

    def attestation_requests(self) -> list[Recorded]:
        with self.lock:
            return [r for r in self.requests if r.path.startswith("/.well-known/")]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@dataclass(frozen=True)
class FakeEvidence:
    tls_public_key: str
    release_tag: str
    release_digest: str
    collateral_expires_at: int


class FakeVerifier:
    """Stands in for `verify_router_document`. Checks the nonce and trusts the claimed key."""

    def __init__(self, collateral_seconds: int = 30 * 24 * 60 * 60) -> None:
        self.collateral_seconds = collateral_seconds
        self.calls: list[tuple[bytes, str, int]] = []
        self.error: Exception | None = None
        self.lock = threading.Lock()

    def __call__(self, document: bytes, nonce: bytes, repo: str, now: int) -> FakeEvidence:
        with self.lock:
            self.calls.append((nonce, repo, now))
        if self.error is not None:
            raise self.error
        parsed = json.loads(document)
        if parsed["nonce"] != nonce.hex():
            raise ValueError("nonce mismatch")
        return FakeEvidence(
            tls_public_key=parsed["spki"],
            release_tag=parsed["tag"],
            release_digest=parsed["digest"],
            collateral_expires_at=now + self.collateral_seconds,
        )
