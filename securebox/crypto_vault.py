from __future__ import annotations

from datetime import datetime, timezone
from hmac import compare_digest

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from .crypto_ext import (
    KEY_KEK_VERSION,
    CryptoExtError,
    GrantContext,
    InvalidPackageError,
    UserKeyContext,
    build_sbkey_package,
    generate_user_keypair,
    open_grant_key_at_rest,
    open_grant_content,
    open_private_key,
    seal_grant_content,
    seal_grant_key_at_rest,
    seal_private_key,
    unwrap_and_verify_sbkey,
)
from .database import SessionLocal
from .domain.errors import DomainError
from .models import AccessGrant, UserKey, now_utc
from .vault import SealedShare, VaultKey


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _grant_context(data: dict) -> GrantContext:
    identifiers = ("owner_id", "recipient_id", "grant_id", "publication_id", "recipient_key_id")
    if any(not isinstance(data.get(name), str) for name in identifiers):
        raise DomainError("vault_unavailable")
    version = data.get("publication_version")
    if type(version) is not int:
        raise DomainError("vault_unavailable")
    try:
        return GrantContext(
            owner_id=data["owner_id"],
            requester_id=data["recipient_id"],
            grant_id=data["grant_id"],
            publication_id=data["publication_id"],
            publication_version=version,
            recipient_key_id=data["recipient_key_id"],
        )
    except ValueError as exc:
        raise DomainError("vault_unavailable") from exc


class LocalCryptoVaultClient:
    def __init__(self, key_kek: bytes):
        if len(key_kek) != 32:
            raise ValueError("KEY_KEK_V1 must be 32 bytes")
        self._key_kek = bytes(key_kek)

    def create_key(self, owner_id: str, key_id: str) -> VaultKey:
        try:
            pair = generate_user_keypair("encryption", owner_label=owner_id)
            context = UserKeyContext("encryption", owner_id, key_id)
            envelope, wrapped_dek, version = seal_private_key(
                pair.private_key_der, self._key_kek, context,
            )
        except (CryptoExtError, ValueError) as exc:
            raise DomainError("vault_unavailable") from exc
        return VaultKey(
            reference=f"keys/{key_id}",
            public_key_pem=pair.public_key_pem,
            fingerprint=pair.fingerprint,
            private_key_envelope=envelope,
            private_key_wrapped_dek=wrapped_dek,
            private_key_kek_version=version,
        )

    def prepare_share(
        self, context: dict, recipient_key_ref: str, expires_at: str, plaintext: bytes,
    ) -> SealedShare:
        grant_context = _grant_context(context)
        try:
            expiration = _as_utc(datetime.fromisoformat(expires_at))
        except ValueError as exc:
            raise DomainError("vault_unavailable") from exc
        if expiration <= now_utc():
            raise DomainError("vault_unavailable")
        try:
            with SessionLocal() as db:
                key = db.scalar(select(UserKey).where(UserKey.vault_key_ref == recipient_key_ref))
                if (
                    key is None
                    or key.owner_id != grant_context.requester_id
                    or key.id != grant_context.recipient_key_id
                    or key.purpose != "encryption"
                    or key.status != "active"
                    or _as_utc(key.expires_at) <= now_utc()
                ):
                    raise DomainError("vault_unavailable")
                public_key_pem = key.public_key_pem
        except SQLAlchemyError as exc:
            raise DomainError("vault_unavailable") from exc

        try:
            sealed = seal_grant_content(plaintext, grant_context, public_key_pem)
            key_envelope, wrapped_dek, version = seal_grant_key_at_rest(
                sealed.grant_key, self._key_kek, grant_context,
            )
        except CryptoExtError as exc:
            raise DomainError("vault_unavailable") from exc

        return SealedShare(
            key_reference=f"shares/{grant_context.grant_id}",
            ciphertext=sealed.encrypted_content,
            encrypted_key=sealed.package_encrypted_key,
            sharing_key_envelope=key_envelope,
            sharing_key_wrapped_dek=wrapped_dek,
            sharing_key_kek_version=version,
        )

    def validate_package(
        self, context: dict, recipient_key_ref: str, sharing_key_ref: str, encrypted_key: bytes,
    ) -> bool:
        grant_context = _grant_context(context)
        try:
            with SessionLocal() as db:
                key = db.scalar(select(UserKey).where(UserKey.vault_key_ref == recipient_key_ref))
                grant = db.get(AccessGrant, grant_context.grant_id)
                if (
                    key is None
                    or grant is None
                    or key.owner_id != grant_context.requester_id
                    or key.id != grant_context.recipient_key_id
                    or key.purpose != "encryption"
                    or key.status != "active"
                    or grant.status not in {"awaiting_key", "active"}
                    or grant.vault_sharing_key_ref != sharing_key_ref
                    or grant.recipient_key_id != key.id
                    or grant.package_encrypted_key is None
                    or not compare_digest(grant.package_encrypted_key, encrypted_key)
                    or key.private_key_envelope is None
                    or key.private_key_wrapped_dek is None
                    or key.private_key_kek_version != KEY_KEK_VERSION
                    or grant.sharing_key_envelope is None
                    or grant.sharing_key_wrapped_dek is None
                    or grant.sharing_key_kek_version != KEY_KEK_VERSION
                ):
                    return False
                private_key_material = (
                    key.id, key.owner_id, key.private_key_envelope, key.private_key_wrapped_dek,
                    key.private_key_kek_version,
                )
                grant_key_material = (
                    grant.sharing_key_envelope, grant.sharing_key_wrapped_dek, grant.sharing_key_kek_version,
                )
        except SQLAlchemyError as exc:
            raise DomainError("vault_unavailable") from exc

        key_id, owner_id, private_envelope, private_wrapped_dek, private_version = private_key_material
        key_context = UserKeyContext("encryption", owner_id, key_id)
        try:
            if private_version != KEY_KEK_VERSION:
                raise DomainError("vault_unavailable")
            private_key_der = open_private_key(
                private_envelope, private_wrapped_dek, self._key_kek, key_context,
            )
            sharing_envelope, sharing_wrapped_dek, sharing_version = grant_key_material
            if sharing_version != KEY_KEK_VERSION:
                raise DomainError("vault_unavailable")
            grant_key = open_grant_key_at_rest(
                sharing_envelope, sharing_wrapped_dek, self._key_kek, grant_context,
            )
            package = build_sbkey_package(grant_context, encrypted_key)
            unwrap_and_verify_sbkey(package, grant_context, private_key_der, grant_key)
        except InvalidPackageError:
            return False
        except CryptoExtError as exc:
            raise DomainError("vault_unavailable") from exc
        return True

    def open_share(self, context: dict, sharing_key_ref: str, ciphertext: bytes) -> bytes:
        grant_context = _grant_context(context)
        try:
            with SessionLocal() as db:
                grant = db.get(AccessGrant, grant_context.grant_id)
                if (
                    grant is None
                    or grant.status != "active"
                    or grant.vault_sharing_key_ref != sharing_key_ref
                    or grant.recipient_key_id != grant_context.recipient_key_id
                    or grant.sharing_key_envelope is None
                    or grant.sharing_key_wrapped_dek is None
                    or grant.sharing_key_kek_version != KEY_KEK_VERSION
                ):
                    raise DomainError("vault_unavailable")
                envelope = grant.sharing_key_envelope
                wrapped_dek = grant.sharing_key_wrapped_dek
        except SQLAlchemyError as exc:
            raise DomainError("vault_unavailable") from exc

        try:
            grant_key = open_grant_key_at_rest(
                envelope, wrapped_dek, self._key_kek, grant_context,
            )
            return open_grant_content(ciphertext, grant_key, grant_context)
        except CryptoExtError as exc:
            raise DomainError("vault_unavailable") from exc
