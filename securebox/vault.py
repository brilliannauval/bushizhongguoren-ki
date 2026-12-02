from base64 import b64decode, b64encode
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Protocol

import httpx
from Crypto.PublicKey import RSA

from .domain.errors import DomainError


@dataclass(frozen=True)
class VaultKey:
    reference: str
    public_key_pem: str
    fingerprint: str
    private_key_envelope: bytes | None = field(default=None, repr=False)
    private_key_wrapped_dek: bytes | None = field(default=None, repr=False)
    private_key_kek_version: str | None = None


@dataclass(frozen=True)
class SealedShare:
    key_reference: str
    ciphertext: bytes
    encrypted_key: bytes
    sharing_key_envelope: bytes | None = field(default=None, repr=False)
    sharing_key_wrapped_dek: bytes | None = field(default=None, repr=False)
    sharing_key_kek_version: str | None = None


class VaultOperations(Protocol):
    def create_key(self, owner_id: str, key_id: str) -> VaultKey: ...

    def prepare_share(self, context: dict, recipient_key_ref: str, expires_at: str, plaintext: bytes) -> SealedShare: ...

    def validate_package(self, context: dict, recipient_key_ref: str, sharing_key_ref: str, encrypted_key: bytes) -> bool: ...

    def open_share(self, context: dict, sharing_key_ref: str, ciphertext: bytes) -> bytes: ...


def encode_bytes(data: bytes) -> str:
    return b64encode(data).decode("ascii")


def _reference(value: object) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= 255 or "\x00" in value:
        raise ValueError("Invalid vault reference")
    return value


class VaultClient:
    def __init__(self, url: str | None, token: str | None):
        self.url = url
        self.token = token

    def _post(self, path: str, payload: dict) -> dict:
        if not self.url or not self.token:
            raise DomainError("vault_unavailable")
        try:
            response = httpx.post(
                self.url.rstrip("/") + path, json=payload,
                headers={"Authorization": f"Bearer {self.token}"}, timeout=20, trust_env=False,
            )
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise DomainError("vault_unavailable") from exc
        if not isinstance(data, dict):
            raise DomainError("vault_unavailable")
        return data

    def create_key(self, owner_id: str, key_id: str) -> VaultKey:
        row = self._post("/v1/keys", {"owner_id": owner_id, "key_id": key_id, "purpose": "encryption"})
        try:
            key = RSA.import_key(row["public_key_pem"])
            if key.has_private() or key.size_in_bits() != 2048:
                raise ValueError("Expected a 2048-bit RSA public key")
            return VaultKey(
                _reference(row["key_ref"]), key.export_key().decode("ascii"),
                sha256(key.export_key(format="DER")).hexdigest(),
            )
        except (KeyError, ValueError, TypeError, IndexError) as exc:
            raise DomainError("vault_unavailable") from exc

    def prepare_share(self, context: dict, recipient_key_ref: str, expires_at: str, plaintext: bytes) -> SealedShare:
        row = self._post("/v1/shares/prepare", {
            "context": context, "recipient_key_ref": recipient_key_ref, "expires_at": expires_at,
            "content_base64": encode_bytes(plaintext),
        })
        try:
            encrypted_key = b64decode(row["encrypted_key"], validate=True)
            ciphertext = b64decode(row["ciphertext_base64"], validate=True)
            if len(encrypted_key) != 256 or not len(plaintext) < len(ciphertext) <= len(plaintext) + 65536:
                raise ValueError("Invalid encrypted share")
            return SealedShare(_reference(row["sharing_key_ref"]), ciphertext, encrypted_key)
        except (KeyError, ValueError, TypeError) as exc:
            raise DomainError("vault_unavailable") from exc

    def validate_package(self, context: dict, recipient_key_ref: str, sharing_key_ref: str, encrypted_key: bytes) -> bool:
        row = self._post("/v1/shares/validate", {
            "context": context, "recipient_key_ref": recipient_key_ref, "sharing_key_ref": sharing_key_ref,
            "encrypted_key": encode_bytes(encrypted_key),
        })
        if type(row.get("valid")) is not bool:
            raise DomainError("vault_unavailable")
        return row["valid"]

    def open_share(self, context: dict, sharing_key_ref: str, ciphertext: bytes) -> bytes:
        row = self._post("/v1/shares/open", {
            "context": context, "sharing_key_ref": sharing_key_ref, "ciphertext_base64": encode_bytes(ciphertext),
        })
        try:
            return b64decode(row["content_base64"], validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise DomainError("vault_unavailable") from exc
