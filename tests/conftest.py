"""Shared pytest fixtures."""
from __future__ import annotations

import base64
from typing import NamedTuple

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


class Keypair(NamedTuple):
    private_b64: str
    public_b64: str


def make_keypair() -> Keypair:
    priv = ed25519.Ed25519PrivateKey.generate()
    seed = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                              serialization.NoEncryption())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return Keypair(base64.urlsafe_b64encode(seed).decode(), base64.urlsafe_b64encode(pub).decode())


@pytest.fixture
def vendor_keypair(monkeypatch) -> Keypair:
    """Ephemeral vendor keypair, installed as the embedded verification key for this test.

    Tests never touch the real production private key, which lives only in vendor custody.
    """
    kp = make_keypair()
    monkeypatch.setattr("shadow_audit.licensing.DEFAULT_ED25519_PUBLIC_KEY_B64", kp.public_b64)
    monkeypatch.delenv("SHADOW_AUDIT_LICENSE_PRIVKEY", raising=False)
    return kp
