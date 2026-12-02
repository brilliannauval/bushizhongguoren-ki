"""Assignment 2 grant content sealing, .sbkey RSA-OAEP wrapping, and at-rest key sealing."""

from __future__ import annotations

import base64
import hmac
import json
import re
import secrets
from dataclasses import dataclass

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from ..envelope import EnvelopeError, open_payload, seal_payload
from .contexts import (
    GrantContext,
    SignedArtifactContext,
    grant_content_aad,
    grant_key_aad,
    grant_package_label,
    signed_artifact_aad,
)
from .errors import ContentAuthenticationError, InvalidPackageError, KeyWrapError

GRANT_KEY_BYTES = 32
GCM_IV_BYTES = 12
GCM_TAG_BYTES = 16
RSA_2048_BYTES = 256
MAX_SBKEY_PACKAGE_BYTES = 16 * 1024
SBKEY_VERSION = 1
SBKEY_ALGORITHM = "RSA-OAEP-SHA256"
SBKEY_FIELDS = frozenset(
    {
        "version",
        "grant_id",
        "publication_id",
        "publication_version",
        "recipient_key_id",
        "algorithm",
        "encrypted_key",
    }
)
KEY_KEK_VERSION = "KEY_KEK_V1"
_STRICT_STD_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


@dataclass(frozen=True)
class GrantSealResult:
    grant_key: bytes
    encrypted_content: bytes
    content_size_bytes: int
    package_encrypted_key: bytes
    sbkey_package: dict[str, object]
    sbkey_bytes: bytes

    def __repr__(self) -> str:
        return (
            f"GrantSealResult(content_size_bytes={self.content_size_bytes}, "
            f"encrypted_bytes={len(self.encrypted_content)}, "
            "grant_key=<redacted>)"
        )


def _reject_json_constant(_value: str) -> None:
    raise ValueError("Non-standard JSON constant")


def build_sbkey_package(context: GrantContext, encrypted_key_bytes: bytes) -> dict[str, object]:
    if not isinstance(encrypted_key_bytes, (bytes, bytearray)) or len(encrypted_key_bytes) != RSA_2048_BYTES:
        raise KeyWrapError("Wrapped package key must be 256 bytes for RSA-2048.")
    return {
        "version": SBKEY_VERSION,
        "grant_id": context.grant_id,
        "publication_id": context.publication_id,
        "publication_version": context.publication_version,
        "recipient_key_id": context.recipient_key_id,
        "algorithm": SBKEY_ALGORITHM,
        "encrypted_key": base64.b64encode(bytes(encrypted_key_bytes)).decode("ascii"),
    }


def serialize_sbkey_package(package: dict[str, object]) -> bytes:
    return (json.dumps(package, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def parse_sbkey_package(raw: bytes | str | dict[str, object]) -> tuple[dict[str, object], bytes]:
    """Validate strict .sbkey UTF-8 JSON schema and standard base64 RSA-2048 ciphertext."""
    try:
        if isinstance(raw, bytes):
            if len(raw) > MAX_SBKEY_PACKAGE_BYTES:
                raise InvalidPackageError()
            obj = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        elif isinstance(raw, str):
            raw_bytes = raw.encode("utf-8")
            if len(raw_bytes) > MAX_SBKEY_PACKAGE_BYTES:
                raise InvalidPackageError()
            obj = json.loads(raw, parse_constant=_reject_json_constant)
        elif isinstance(raw, dict):
            serialized = json.dumps(raw, separators=(",", ":"), allow_nan=False).encode("utf-8")
            if len(serialized) > MAX_SBKEY_PACKAGE_BYTES:
                raise InvalidPackageError()
            obj = raw
        else:
            raise InvalidPackageError()
    except InvalidPackageError:
        raise
    except Exception as exc:
        raise InvalidPackageError() from exc

    if not isinstance(obj, dict) or set(obj.keys()) != SBKEY_FIELDS:
        raise InvalidPackageError()
    if type(obj["version"]) is not int or obj["version"] != SBKEY_VERSION:
        raise InvalidPackageError()
    if type(obj["publication_version"]) is not int or obj["publication_version"] < 1:
        raise InvalidPackageError()
    if obj["algorithm"] != SBKEY_ALGORITHM:
        raise InvalidPackageError()

    for id_field in ("grant_id", "publication_id", "recipient_key_id"):
        value = obj[id_field]
        if not isinstance(value, str) or not (1 <= len(value) <= 128):
            raise InvalidPackageError()

    enc_b64 = obj["encrypted_key"]
    if not isinstance(enc_b64, str) or not _STRICT_STD_B64_RE.fullmatch(enc_b64) or len(enc_b64) % 4 != 0:
        raise InvalidPackageError()
    try:
        enc_bytes = base64.b64decode(enc_b64, validate=True)
    except Exception as exc:
        raise InvalidPackageError() from exc
    if base64.b64encode(enc_bytes).decode("ascii") != enc_b64 or len(enc_bytes) != RSA_2048_BYTES:
        raise InvalidPackageError()

    return obj, enc_bytes


def seal_grant_content(
    plaintext: bytes,
    context: GrantContext,
    recipient_public_key_pem: str,
    *,
    grant_key: bytes | None = None,
) -> GrantSealResult:
    """Seal grant plaintext under a fresh AES-256-GCM key and wrap that key for the recipient."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValueError("plaintext must be bytes")
    key = secrets.token_bytes(GRANT_KEY_BYTES) if grant_key is None else bytes(grant_key)
    if len(key) != GRANT_KEY_BYTES:
        raise KeyWrapError("Grant symmetric key must be 32 bytes.")

    try:
        rsa_pub = RSA.import_key(recipient_public_key_pem.encode("ascii"))
    except Exception as exc:
        raise KeyWrapError("Invalid recipient RSA public key.") from exc
    if rsa_pub.has_private() or rsa_pub.size_in_bits() != 2048:
        raise KeyWrapError("Recipient key must be an RSA-2048 public key.")

    nonce = secrets.token_bytes(GCM_IV_BYTES)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=GCM_TAG_BYTES)
    cipher.update(grant_content_aad(context))
    ciphertext, tag = cipher.encrypt_and_digest(bytes(plaintext))
    encrypted_content = nonce + ciphertext + tag

    oaep = PKCS1_OAEP.new(rsa_pub, hashAlgo=SHA256, label=grant_package_label(context))
    package_encrypted_key = oaep.encrypt(key)
    sbkey_package = build_sbkey_package(context, package_encrypted_key)
    sbkey_bytes = serialize_sbkey_package(sbkey_package)

    return GrantSealResult(
        grant_key=key,
        encrypted_content=encrypted_content,
        content_size_bytes=len(plaintext),
        package_encrypted_key=package_encrypted_key,
        sbkey_package=sbkey_package,
        sbkey_bytes=sbkey_bytes,
    )


def unwrap_and_verify_sbkey(
    raw_package: bytes | str | dict[str, object],
    expected_context: GrantContext,
    recipient_private_key_der: bytes,
    expected_grant_key: bytes,
) -> bytes:
    """Validate, RSA-OAEP unwrap, and constant-time verify an external .sbkey package."""
    package, encrypted_key_bytes = parse_sbkey_package(raw_package)
    if (
        not hmac.compare_digest(str(package["grant_id"]).encode("utf-8"), expected_context.grant_id.encode("utf-8"))
        or not hmac.compare_digest(
            str(package["publication_id"]).encode("utf-8"),
            expected_context.publication_id.encode("utf-8"),
        )
        or not hmac.compare_digest(
            str(package["recipient_key_id"]).encode("utf-8"),
            expected_context.recipient_key_id.encode("utf-8"),
        )
        or package["publication_version"] != expected_context.publication_version
    ):
        raise InvalidPackageError()

    if not isinstance(expected_grant_key, (bytes, bytearray)) or len(expected_grant_key) != GRANT_KEY_BYTES:
        raise InvalidPackageError()

    try:
        rsa_priv = RSA.import_key(recipient_private_key_der)
        if not rsa_priv.has_private() or rsa_priv.size_in_bits() != 2048:
            raise InvalidPackageError()
        oaep = PKCS1_OAEP.new(rsa_priv, hashAlgo=SHA256, label=grant_package_label(expected_context))
        unwrapped = oaep.decrypt(encrypted_key_bytes)
    except InvalidPackageError:
        raise
    except Exception as exc:
        raise InvalidPackageError() from exc

    if len(unwrapped) != GRANT_KEY_BYTES or not hmac.compare_digest(unwrapped, bytes(expected_grant_key)):
        raise InvalidPackageError()
    return unwrapped


def open_grant_content(
    encrypted_content: bytes,
    grant_key: bytes,
    context: GrantContext,
) -> bytes:
    """Authenticate and decrypt a grant content envelope; never returns partial plaintext."""
    if not isinstance(grant_key, (bytes, bytearray)) or len(grant_key) != GRANT_KEY_BYTES:
        raise ContentAuthenticationError("Invalid grant key.")
    if not isinstance(encrypted_content, (bytes, bytearray)) or len(encrypted_content) < GCM_IV_BYTES + GCM_TAG_BYTES:
        raise ContentAuthenticationError("Grant payload envelope is truncated.")
    raw = bytes(encrypted_content)
    nonce = raw[:GCM_IV_BYTES]
    ciphertext = raw[GCM_IV_BYTES:-GCM_TAG_BYTES]
    tag = raw[-GCM_TAG_BYTES:]
    cipher = AES.new(bytes(grant_key), AES.MODE_GCM, nonce=nonce, mac_len=GCM_TAG_BYTES)
    cipher.update(grant_content_aad(context))
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise ContentAuthenticationError("Grant payload authentication failed.") from exc


def seal_grant_key_at_rest(
    grant_key: bytes,
    key_kek: bytes,
    context: GrantContext,
) -> tuple[bytes, bytes, str]:
    """Seal a per-grant symmetric key at rest under KEY_KEK_V1."""
    if not isinstance(grant_key, (bytes, bytearray)) or len(grant_key) != GRANT_KEY_BYTES:
        raise KeyWrapError("Grant key must be 32 bytes.")
    if not isinstance(key_kek, (bytes, bytearray)) or len(key_kek) != 32:
        raise KeyWrapError("KEY_KEK_V1 must be 32 bytes.")
    envelope, wrapped_dek = seal_payload(bytes(grant_key), bytes(key_kek), grant_key_aad(context))
    return envelope, wrapped_dek, KEY_KEK_VERSION


def open_grant_key_at_rest(
    envelope: bytes,
    wrapped_dek: bytes,
    key_kek: bytes,
    context: GrantContext,
) -> bytes:
    """Authenticate and recover a per-grant symmetric key sealed under KEY_KEK_V1."""
    if not isinstance(key_kek, (bytes, bytearray)) or len(key_kek) != 32:
        raise KeyWrapError("KEY_KEK_V1 must be 32 bytes.")
    try:
        grant_key = open_payload(envelope, wrapped_dek, bytes(key_kek), grant_key_aad(context))
    except EnvelopeError as exc:
        raise KeyWrapError("Grant key authentication failed.") from exc
    if len(grant_key) != GRANT_KEY_BYTES:
        raise KeyWrapError("Recovered grant key has invalid length.")
    return grant_key


def seal_signed_artifact(
    signed_pdf_bytes: bytes,
    kek_v1: bytes,
    context: SignedArtifactContext,
) -> tuple[bytes, bytes]:
    """Seal a self-verified signed PDF derivative under Assignment 1 KEK_V1."""
    if not isinstance(signed_pdf_bytes, (bytes, bytearray)) or not signed_pdf_bytes:
        raise KeyWrapError("Signed PDF artifact cannot be empty.")
    if not isinstance(kek_v1, (bytes, bytearray)) or len(kek_v1) != 32:
        raise KeyWrapError("KEK_V1 must be 32 bytes.")
    return seal_payload(bytes(signed_pdf_bytes), bytes(kek_v1), signed_artifact_aad(context))


def open_signed_artifact(
    envelope: bytes,
    wrapped_dek: bytes,
    kek_v1: bytes,
    context: SignedArtifactContext,
) -> bytes:
    """Authenticate and recover a stored signed PDF derivative sealed under KEK_V1."""
    if not isinstance(kek_v1, (bytes, bytearray)) or len(kek_v1) != 32:
        raise KeyWrapError("KEK_V1 must be 32 bytes.")
    try:
        return open_payload(envelope, wrapped_dek, bytes(kek_v1), signed_artifact_aad(context))
    except EnvelopeError as exc:
        raise ContentAuthenticationError("Signed PDF artifact authentication failed.") from exc
