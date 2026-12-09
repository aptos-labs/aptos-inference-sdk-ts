"""Errors of the plugin.

No class here derives from `OSError`. httpcore turns an `OSError` raised during the TLS
handshake into a generic connect error, and the transport must still see a pin mismatch.
"""

from __future__ import annotations


class AptosInferenceError(Exception):
    """Base class of the plugin errors."""


class ConfigError(AptosInferenceError):
    """A plugin setting is not valid."""


class OriginError(AptosInferenceError):
    """A request or an attestation does not belong to the configured router."""


class RedirectRefusedError(AptosInferenceError):
    """The router answered with a redirect. The plugin never follows one."""


class PinMismatchError(AptosInferenceError):
    """The TLS key of a connection is not the attested key."""


class ReleaseNotPinnedError(AptosInferenceError):
    """The attested release digest is not in the accepted list."""

    def __init__(self, release_digest: str) -> None:
        super().__init__(f"attested release digest {release_digest} is not pinned")
        self.release_digest = release_digest
