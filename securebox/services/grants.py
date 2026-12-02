from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
from hmac import compare_digest
from uuid import uuid4

from sqlalchemy import delete, func, select
from sqlalchemy.orm import aliased

from ..crypto import CryptoError
from ..domain.errors import DomainError
from ..envelope import EnvelopeError
from ..jobs.common import enqueue_object_cleanup
from ..models import AccessGrant, AccessRequest, Item, Publication, User, UserKey, now_utc
from .grant_lifecycle import APPROVAL_TIMEOUT, LIVE_GRANTS, as_utc, close_grant
from .items import _metadata, _variant_plaintext
from .sharing import _lock_active_accounts, _page, lock_owner_request

GRANT_LIFETIME = timedelta(days=7)


@dataclass
class GrantRecord:
    grant: AccessGrant
    access: AccessRequest
    publication: Publication
    item: Item
    key: UserKey

    def context(self) -> dict:
        return {
            "version": 1, "grant_id": self.grant.id, "publication_id": self.publication.id,
            "publication_version": self.grant.publication_version, "recipient_key_id": self.key.id,
            "owner_id": self.publication.owner_id, "recipient_id": self.access.requester_id,
        }


def _grant_query():
    owner = aliased(User)
    recipient = aliased(User)
    return (
        select(AccessGrant, AccessRequest, Publication, Item, UserKey)
        .join(AccessRequest, AccessGrant.request_id == AccessRequest.id)
        .join(Publication, AccessRequest.publication_id == Publication.id)
        .join(Item, Publication.item_id == Item.id)
        .join(UserKey, AccessGrant.recipient_key_id == UserKey.id)
        .join(owner, Publication.owner_id == owner.id)
        .join(recipient, AccessRequest.requester_id == recipient.id)
        .where(owner.deleted_at.is_(None), recipient.deleted_at.is_(None))
    )


def _get_grant(db, grant_id, user_id, *, publisher=False, lock=False) -> GrantRecord:
    scope = Publication.owner_id if publisher else AccessRequest.requester_id
    query = _grant_query().where(AccessGrant.id == grant_id, scope == user_id, AccessGrant.status != "preparing")
    if lock:
        query = query.with_for_update(of=AccessGrant).execution_options(populate_existing=True)
    row = db.execute(query).one_or_none()
    if row is None:
        raise DomainError("not_found")
    return GrantRecord(*row)


def _require_live(record: GrantRecord, *, active=False):
    grant, access, publication, item, key = (
        record.grant, record.access, record.publication, record.item, record.key,
    )
    now = now_utc()
    if (
        grant.status not in ("awaiting_key", "active") or as_utc(grant.expires_at) <= now
        or publication.status != "published" or publication.version != grant.publication_version
        or item.status != "complete" or access.status != "approved"
        or key.status != "active" or as_utc(key.expires_at) <= now
        or key.id != access.recipient_key_id or key.owner_id != access.requester_id
    ):
        raise DomainError("grant_inactive")
    if active and grant.status != "active":
        raise DomainError("grant_locked")


def _abandon_approval(db, grant_id, owner_id):
    db.rollback()
    object_key = db.scalar(
        delete(AccessGrant).where(AccessGrant.id == grant_id, AccessGrant.status == "preparing")
        .returning(AccessGrant.object_key)
    )
    enqueue_object_cleanup(db, [object_key], owner_id)
    db.commit()


def approve(db, settings, store, crypto, vault, request_id, owner_id, idempotency_key):
    row = lock_owner_request(db, request_id, owner_id, exclusive=True)
    access = row[0]
    existing = db.scalar(
        select(AccessGrant).where(AccessGrant.request_id == request_id)
        .with_for_update().execution_options(populate_existing=True)
    )
    now = now_utc()
    if existing is not None:
        if existing.approval_key != idempotency_key:
            raise DomainError("idempotency_conflict")
        if existing.status != "preparing":
            _require_live(_get_grant(db, existing.id, owner_id, publisher=True))
            return (*row, existing)
        if as_utc(existing.created_at) > now - APPROVAL_TIMEOUT:
            raise DomainError("operation_in_progress")
        enqueue_object_cleanup(db, [existing.object_key], owner_id)
        db.delete(existing)
        db.flush()
    elif db.scalar(select(AccessGrant.id).join(AccessRequest, AccessGrant.request_id == AccessRequest.id)
                   .join(Publication, AccessRequest.publication_id == Publication.id).where(
                       Publication.owner_id == owner_id, AccessGrant.approval_key == idempotency_key,
                   )):
        raise DomainError("idempotency_conflict")

    if access.status != "pending":
        raise DomainError("conflict")
    key = db.get(UserKey, access.recipient_key_id) if access.recipient_key_id else None
    if not key or key.status != "active" or as_utc(key.expires_at) <= now or key.owner_id != access.requester_id:
        raise DomainError("recipient_key_required")

    publication = db.get(Publication, access.publication_id)
    item = db.get(Item, publication.item_id)
    used = db.scalar(
        select(func.coalesce(func.sum(AccessGrant.content_size_bytes), 0))
        .join(AccessRequest, AccessGrant.request_id == AccessRequest.id)
        .join(Publication, AccessRequest.publication_id == Publication.id)
        .where(Publication.owner_id == owner_id, AccessGrant.status.in_(LIVE_GRANTS), AccessGrant.expires_at > now)
    )
    if used + item.original_size > settings.user_storage_limit_bytes:
        raise DomainError("storage_quota_exceeded")

    grant_id = str(uuid4())
    grant = AccessGrant(
        id=grant_id, request_id=request_id, recipient_key_id=key.id, publication_version=publication.version,
        approval_key=idempotency_key, status="preparing", object_key=grant_id, content_size_bytes=item.original_size,
        created_at=now, expires_at=min(now + GRANT_LIFETIME, as_utc(key.expires_at)),
    )
    context = GrantRecord(grant, access, publication, item, key).context()
    key_ref, expiry = key.vault_key_ref, grant.expires_at.isoformat()
    db.add(grant)
    db.commit()

    try:
        try:
            plaintext = _variant_plaintext(item, "aes", db, settings, store, crypto)
            db.rollback()
            sealed = vault.prepare_share(context, key_ref, expiry, plaintext)
        except (OSError, CryptoError, EnvelopeError) as exc:
            raise DomainError("service_unavailable") from exc

        row = lock_owner_request(db, request_id, owner_id)
        access = row[0]
        grant = db.scalar(
            select(AccessGrant).where(AccessGrant.id == grant_id)
            .with_for_update().execution_options(populate_existing=True)
        )
        key = db.get(UserKey, context["recipient_key_id"])
        now = now_utc()
        if (
            not grant or grant.status != "preparing" or access.status != "pending"
            or access.recipient_key_id != context["recipient_key_id"]
            or access.publication_version != grant.publication_version or not key or key.status != "active"
            or as_utc(grant.created_at) <= now - APPROVAL_TIMEOUT or as_utc(grant.expires_at) <= now
        ):
            raise DomainError("conflict")
        try:
            store.put(grant.object_key, sealed.ciphertext)
        except OSError as exc:
            raise DomainError("service_unavailable") from exc
        grant.vault_sharing_key_ref = sealed.key_reference
        grant.package_encrypted_key = sealed.encrypted_key
        grant.sharing_key_envelope = sealed.sharing_key_envelope
        grant.sharing_key_wrapped_dek = sealed.sharing_key_wrapped_dek
        grant.sharing_key_kek_version = sealed.sharing_key_kek_version
        grant.status = "awaiting_key"
        access.status = "approved"
        access.responded_at = now
        db.commit()
    except Exception:
        _abandon_approval(db, grant_id, owner_id)
        raise
    return (*row, grant)


def export_package(db, grant_id, owner_id):
    record = _get_grant(db, grant_id, owner_id, publisher=True)
    _require_live(record)
    context = record.context()
    return {
        **{name: context[name] for name in (
            "version", "grant_id", "publication_id", "publication_version", "recipient_key_id",
        )},
        "algorithm": "RSA-OAEP-SHA256",
    }, record.grant.package_encrypted_key


def import_package(db, vault, user_id, package, encrypted_key):
    grant_id = str(package.grant_id)
    record = _get_grant(db, grant_id, user_id)
    _require_live(record)
    context = record.context()
    if (
        str(package.publication_id) != context["publication_id"]
        or package.publication_version != context["publication_version"]
        or str(package.recipient_key_id) != context["recipient_key_id"]
        or not compare_digest(encrypted_key, record.grant.package_encrypted_key)
    ):
        raise DomainError("invalid_package")

    key_ref, sharing_ref = record.key.vault_key_ref, record.grant.vault_sharing_key_ref
    owner_id = record.publication.owner_id
    db.rollback()
    if not vault.validate_package(context, key_ref, sharing_ref, encrypted_key):
        raise DomainError("invalid_package")

    _lock_active_accounts(db, owner_id, user_id)
    record = _get_grant(db, grant_id, user_id, lock=True)
    _require_live(record)
    if record.grant.status == "awaiting_key":
        record.grant.status = "active"
        record.grant.activated_at = now_utc()
    db.commit()
    return record


def list_shared(db, user_id, limit, cursor):
    now = now_utc()
    query = _grant_query().where(
        AccessRequest.requester_id == user_id, AccessGrant.status == "active",
        AccessRequest.status == "approved", AccessGrant.expires_at > now,
        Publication.status == "published", Publication.version == AccessGrant.publication_version,
        Item.status == "complete", UserKey.status == "active", UserKey.expires_at > now,
    )
    rows, next_cursor = _page(db, query, AccessGrant, AccessGrant.activated_at, limit, cursor)
    return [GrantRecord(*row) for row in rows], next_cursor


def read_content(db, settings, store, vault, user_id, grant_id):
    record = _get_grant(db, grant_id, user_id)
    _require_live(record, active=True)
    context, sharing_ref = record.context(), record.grant.vault_sharing_key_ref
    object_key, size = record.grant.object_key, record.grant.content_size_bytes
    metadata = _metadata(record.item, settings)
    db.rollback()
    try:
        data = vault.open_share(context, sharing_ref, store.get(object_key))
    except OSError as exc:
        raise DomainError("service_unavailable") from exc
    if len(data) != size or sha256(data).hexdigest() != metadata.get("sha256"):
        raise DomainError("vault_unavailable")
    _require_live(_get_grant(db, grant_id, user_id), active=True)
    return data, metadata


def revoke(db, grant_id, owner_id):
    record = _get_grant(db, grant_id, owner_id, publisher=True)
    _lock_active_accounts(db, owner_id, record.access.requester_id)
    record = _get_grant(db, grant_id, owner_id, publisher=True, lock=True)
    close_grant(db, record.grant, record.access, owner_id)
    db.commit()
