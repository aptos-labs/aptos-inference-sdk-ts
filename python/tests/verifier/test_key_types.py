"""Key types that the port refuses on purpose, unlike Node."""

from __future__ import annotations

import warnings

import pytest
from cryptography.hazmat.primitives import serialization

from aptos_inference_hermes.verifier._x509 import load_spki


def test_refuses_a_dsa_key() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        dsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.dsa")
        key = dsa.generate_private_key(key_size=1024)
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with warnings.catch_warnings(), pytest.raises(ValueError, match="unsupported public key type"):
        warnings.simplefilter("ignore")
        load_spki(spki)
