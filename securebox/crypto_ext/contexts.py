"""Immutable context bindings, domain-separated labels/AADs, and A3 report contracts."""

from __future__ import annotations

from dataclasses import asdict, dataclass


def _validate_id(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not (1 <= len(value) <= 128):
        raise ValueError(f"{field_name} must be a non-empty string up to 128 characters")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E or ch == ":" for ch in value):
        raise ValueError(f"{field_name} contains disallowed characters")


@dataclass(frozen=True)
class UserKeyContext:
    purpose: str
    owner_id: str
    key_id: str

    def __post_init__(self) -> None:
        if self.purpose not in {"encryption", "signing"}:
            raise ValueError("purpose must be 'encryption' or 'signing'")
        _validate_id(self.owner_id, "owner_id")
        _validate_id(self.key_id, "key_id")


@dataclass(frozen=True)
class GrantContext:
    owner_id: str
    requester_id: str
    grant_id: str
    publication_id: str
    publication_version: int
    recipient_key_id: str

    def __post_init__(self) -> None:
        _validate_id(self.owner_id, "owner_id")
        _validate_id(self.requester_id, "requester_id")
        _validate_id(self.grant_id, "grant_id")
        _validate_id(self.publication_id, "publication_id")
        _validate_id(self.recipient_key_id, "recipient_key_id")
        if type(self.publication_version) is not int or self.publication_version < 1:
            raise ValueError("publication_version must be a positive integer")


@dataclass(frozen=True)
class SignedArtifactContext:
    owner_id: str
    item_id: str
    signature_id: str
    signing_key_id: str

    def __post_init__(self) -> None:
        _validate_id(self.owner_id, "owner_id")
        _validate_id(self.item_id, "item_id")
        _validate_id(self.signature_id, "signature_id")
        _validate_id(self.signing_key_id, "signing_key_id")


def user_key_aad(context: UserKeyContext) -> bytes:
    """Domain-separated AEAD AAD for sealing a server-held private key under KEY_KEK_V1."""
    return f"securebox:user-key:v1:{context.purpose}:{context.owner_id}:{context.key_id}:schema1".encode("ascii")


def grant_key_aad(context: GrantContext) -> bytes:
    """Domain-separated AEAD AAD for sealing the per-grant symmetric key under KEY_KEK_V1."""
    return (
        f"securebox:grant-key:v1:{context.owner_id}:{context.requester_id}:{context.grant_id}:"
        f"{context.recipient_key_id}:{context.publication_id}:v{context.publication_version}:schema1"
    ).encode("ascii")


def grant_package_label(context: GrantContext) -> bytes:
    """Canonical RSA-OAEP context label binding an external .sbkey package to its grant."""
    return (
        f"securebox:sbkey:v1:{context.grant_id}:{context.publication_id}:"
        f"v{context.publication_version}:{context.recipient_key_id}"
    ).encode("ascii")


def grant_content_aad(context: GrantContext) -> bytes:
    """Domain-separated AEAD AAD for the grant-specific AES-256-GCM encrypted payload."""
    return (
        f"securebox:grant-content:v1:{context.grant_id}:{context.publication_id}:"
        f"v{context.publication_version}:{context.recipient_key_id}:schema1"
    ).encode("ascii")


def signed_artifact_aad(context: SignedArtifactContext) -> bytes:
    """Domain-separated AEAD AAD for sealing a signed PDF copy under KEK_V1."""
    return (
        f"securebox:signed-pdf:v1:{context.owner_id}:{context.item_id}:"
        f"{context.signature_id}:{context.signing_key_id}:schema1"
    ).encode("ascii")


VALID_VERIFICATION_STATUSES = frozenset({"valid", "modified", "invalid", "unsigned", "unsupported"})
VALID_IDENTITY_STATUSES = frozenset({"known_securebox_key", "untrusted", "unknown"})


@dataclass(frozen=True)
class SignerReport:
    certificate_fingerprint: str
    claimed_name: str | None
    identity_status: str
    key_status: str

    def __post_init__(self) -> None:
        if self.identity_status not in VALID_IDENTITY_STATUSES:
            raise ValueError("Invalid identity_status")

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class PdfVerificationReport:
    status: str
    digest_match: bool | None
    cryptographic_signature_valid: bool | None
    covers_entire_document: bool | None
    signer: SignerReport | None
    claimed_signing_time: str | None
    trusted_timestamp: bool = False

    def __post_init__(self) -> None:
        if self.status not in VALID_VERIFICATION_STATUSES:
            raise ValueError("Invalid verification status")

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "digest_match": self.digest_match,
            "cryptographic_signature_valid": self.cryptographic_signature_valid,
            "covers_entire_document": self.covers_entire_document,
            "signer": self.signer.to_dict() if self.signer is not None else None,
            "claimed_signing_time": self.claimed_signing_time,
            "trusted_timestamp": self.trusted_timestamp,
        }
