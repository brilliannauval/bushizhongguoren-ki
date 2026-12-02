from __future__ import annotations

import hashlib
import hmac
import uuid

from sqlalchemy import func, select

from ..config import Settings
from ..crypto import CryptoError, CryptoProvider
from ..crypto_ext import (
    CryptoExtError,
    KEY_KEK_VERSION,
    MAX_SOURCE_PDF_BYTES,
    SignedArtifactContext,
    UserKeyContext,
    open_private_key,
    open_signed_artifact,
    seal_signed_artifact,
    sign_pdf,
    verify_pdf,
)
from ..domain.errors import DomainError
from ..models import Item, SignedArtifact, User, UserKey, now_utc
from ..services.grant_lifecycle import as_utc
from ..security import Principal
from ..storage import PrivateObjectStore
from .items import _metadata, _variant_plaintext


def _crypto_error(exc: CryptoExtError) -> DomainError:
    return DomainError(exc.code)


def _owned_complete_item(db, owner_id: str, item_id: str) -> Item:
    item = db.scalar(
        select(Item).where(
            Item.id == item_id,
            Item.owner_id == owner_id,
            Item.status != "deleted",
        )
    )
    if not item:
        raise DomainError("not_found")
    if item.status != "complete":
        raise DomainError("item_not_ready")
    return item


def _active_signing_key(db, owner_id: str) -> UserKey:
    key = db.scalar(
        select(UserKey)
        .where(
            UserKey.owner_id == owner_id,
            UserKey.purpose == "signing",
            UserKey.status == "active",
            UserKey.expires_at > now_utc(),
        )
        .order_by(UserKey.created_at.desc(), UserKey.id.desc())
        .limit(1)
        .with_for_update()
    )
    if not key:
        raise DomainError("signing_key_required")
    if (
        not key.certificate_der
        or not key.private_key_envelope
        or not key.private_key_wrapped_dek
        or key.private_key_kek_version != KEY_KEK_VERSION
    ):
        raise DomainError("key_wrap_failed")
    return key


def sign_item(
    db,
    settings: Settings,
    store: PrivateObjectStore,
    crypto: CryptoProvider,
    principal: Principal,
    item_id: str,
    reason: str | None,
) -> dict:
    user = db.scalar(
        select(User)
        .where(User.id == principal.user_id, User.deleted_at.is_(None))
        .with_for_update()
    )
    if not user:
        raise DomainError("not_found")
    item = _owned_complete_item(db, principal.user_id, item_id)
    metadata = _metadata(item, settings)
    if item.kind != "file" or metadata.get("content_type") != "application/pdf":
        raise DomainError("unsupported_pdf")
    key = _active_signing_key(db, principal.user_id)
    context = UserKeyContext(purpose="signing", owner_id=principal.user_id, key_id=key.id)
    try:
        private_key_der = open_private_key(
            key.private_key_envelope,
            key.private_key_wrapped_dek,
            settings.key_kek_v1,
            context,
        )
        source_pdf = _variant_plaintext(item, "aes", db, settings, store, crypto)
        if len(source_pdf) > MAX_SOURCE_PDF_BYTES:
            raise DomainError("file_too_large")
        result = sign_pdf(
            source_pdf,
            private_key_der,
            key.certificate_der,
            reason=reason or None,
        )
        artifact_id = str(uuid.uuid4())
        artifact_context = SignedArtifactContext(
            owner_id=principal.user_id,
            item_id=item.id,
            signature_id=artifact_id,
            signing_key_id=key.id,
        )
        envelope, wrapped_dek = seal_signed_artifact(result.signed_pdf_bytes, settings.kek_v1, artifact_context)
    except DomainError:
        raise
    except CryptoError as exc:
        raise DomainError("internal_error") from exc
    except CryptoExtError as exc:
        raise _crypto_error(exc) from exc

    original_usage = db.scalar(
        select(func.coalesce(func.sum(Item.original_size), 0)).where(
            Item.owner_id == principal.user_id,
            Item.status != "deleted",
        )
    ) or 0
    artifact_usage = db.scalar(
        select(func.coalesce(func.sum(SignedArtifact.content_size_bytes), 0)).where(
            SignedArtifact.owner_id == principal.user_id,
        )
    ) or 0
    if original_usage + artifact_usage + len(result.signed_pdf_bytes) > settings.user_storage_limit_bytes:
        raise DomainError("storage_quota_exceeded")

    try:
        store.put(artifact_id, envelope)
    except OSError as exc:
        raise DomainError("service_unavailable") from exc
    artifact = SignedArtifact(
        id=artifact_id,
        owner_id=principal.user_id,
        item_id=item.id,
        signing_key_id=key.id,
        object_key=artifact_id,
        wrapped_dek=wrapped_dek,
        kek_version="KEK_V1",
        content_size_bytes=len(result.signed_pdf_bytes),
        content_sha256=result.signed_file_sha256,
        reason=reason or None,
        created_at=now_utc(),
    )
    try:
        db.add(artifact)
        db.commit()
    except Exception:
        db.rollback()
        try:
            store.delete(artifact_id)
        except OSError:
            from ..database import SessionLocal
            from ..jobs.common import enqueue_object_cleanup

            with SessionLocal() as cleanup:
                enqueue_object_cleanup(cleanup, [artifact_id], principal.user_id)
                cleanup.commit()
        raise
    db.refresh(artifact)
    return _summary(artifact, key)


def _summary(artifact: SignedArtifact, key: UserKey) -> dict:
    return {
        "id": artifact.id,
        "item_id": artifact.item_id,
        "signing_key_id": artifact.signing_key_id,
        "signer_fingerprint": key.fingerprint,
        "reason": artifact.reason,
        "size_bytes": artifact.content_size_bytes,
        "created_at": artifact.created_at,
    }


def list_item_signatures(db, owner_id: str, item_id: str) -> list[dict]:
    _owned_complete_item(db, owner_id, item_id)
    rows = db.execute(
        select(SignedArtifact, UserKey)
        .join(UserKey, SignedArtifact.signing_key_id == UserKey.id)
        .where(SignedArtifact.owner_id == owner_id, SignedArtifact.item_id == item_id)
        .order_by(SignedArtifact.created_at.desc(), SignedArtifact.id.desc())
    ).all()
    return [_summary(artifact, key) for artifact, key in rows]


def _artifact_data(db, settings: Settings, store: PrivateObjectStore, owner_id: str, signature_id: str):
    row = db.execute(
        select(SignedArtifact, Item)
        .join(Item, SignedArtifact.item_id == Item.id)
        .where(
            SignedArtifact.id == signature_id,
            SignedArtifact.owner_id == owner_id,
            Item.owner_id == owner_id,
            Item.status != "deleted",
        )
    ).one_or_none()
    if not row:
        raise DomainError("not_found")
    artifact, item = row
    if artifact.kek_version != "KEK_V1":
        raise DomainError("key_wrap_failed")
    context = SignedArtifactContext(
        owner_id=owner_id,
        item_id=item.id,
        signature_id=artifact.id,
        signing_key_id=artifact.signing_key_id,
    )
    try:
        signed_pdf = open_signed_artifact(
            store.get(artifact.object_key),
            artifact.wrapped_dek,
            settings.kek_v1,
            context,
        )
    except CryptoExtError as exc:
        raise _crypto_error(exc) from exc
    if (
        len(signed_pdf) != artifact.content_size_bytes
        or not hmac.compare_digest(hashlib.sha256(signed_pdf).hexdigest(), artifact.content_sha256)
    ):
        raise DomainError("content_authentication_failed")
    filename = _metadata(item, settings).get("original_filename", "document.pdf")
    stem = filename.rsplit(".", 1)[0] if "." in filename else filename
    return artifact, signed_pdf, f"{stem}-signed.pdf"


def download_signature(db, settings: Settings, store: PrivateObjectStore, owner_id: str, signature_id: str):
    _, data, filename = _artifact_data(db, settings, store, owner_id, signature_id)
    return data, filename


def _signer_lookup(db, fingerprint: str) -> tuple[str, str]:
    key = db.scalar(
        select(UserKey)
        .join(User, UserKey.owner_id == User.id)
        .where(
            UserKey.purpose == "signing",
            UserKey.fingerprint == fingerprint,
            User.deleted_at.is_(None),
        )
        .limit(1)
    )
    if not key:
        return "untrusted", "unknown"
    if key.status == "revoked":
        status = "revoked"
    elif key.status == "retired":
        status = "retired"
    elif as_utc(key.expires_at) <= now_utc():
        status = "expired"
    else:
        status = "active"
    return "known_securebox_key", status


def verify_signature(db, settings: Settings, store: PrivateObjectStore, owner_id: str, signature_id: str):
    _, signed_pdf, _ = _artifact_data(db, settings, store, owner_id, signature_id)
    try:
        return verify_pdf(signed_pdf, lookup_signer=lambda fingerprint: _signer_lookup(db, fingerprint)).to_dict()
    except CryptoExtError as exc:
        raise _crypto_error(exc) from exc
