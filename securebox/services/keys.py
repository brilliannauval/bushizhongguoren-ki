from datetime import timedelta
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy import select, update

from ..crypto_ext import CryptoExtError, UserKeyContext, generate_user_keypair, seal_private_key
from ..domain.errors import DomainError
from ..models import AccessGrant, AccessRequest, Publication, User, UserKey, now_utc
from .grant_lifecycle import as_utc, close_grant, live_grants_with_requests
from .sharing import _lock_active_accounts


def list_keys(db, user_id, *, purpose="encryption", active_only=False):
    query = (
        select(UserKey).join(User, UserKey.owner_id == User.id)
        .where(UserKey.owner_id == user_id, UserKey.purpose == purpose, User.deleted_at.is_(None))
        .order_by(UserKey.created_at.desc(), UserKey.id.desc())
    )
    if active_only:
        query = query.where(UserKey.status == "active", UserKey.expires_at > now_utc())
    return db.scalars(query).all()


def _latest_key(db, owner_id, purpose):
    return db.scalar(
        select(UserKey).where(UserKey.owner_id == owner_id, UserKey.purpose == purpose)
        .order_by(UserKey.created_at.desc(), UserKey.id.desc()).limit(1)
        .execution_options(populate_existing=True)
    )


def register_key(db, vault, owner_id, settings, *, purpose="encryption"):
    if purpose not in {"encryption", "signing"}:
        raise DomainError("invalid_request")
    _lock_active_accounts(db, owner_id, exclusive=True)
    previous = _latest_key(db, owner_id, purpose)
    if previous and previous.status == "active" and as_utc(previous.expires_at) > now_utc():
        return previous
    previous_id = previous.id if previous else None
    key_id = str(uuid5(NAMESPACE_URL, f"securebox/{purpose}/{owner_id}/{previous_id or 'first'}"))
    owner = db.scalar(select(User).where(User.id == owner_id, User.deleted_at.is_(None)))
    if not owner:
        raise DomainError("not_found")
    owner_label = owner.username
    db.rollback()
    if purpose == "encryption":
        result = vault.create_key(owner_id, key_id)
    else:
        try:
            result = generate_user_keypair("signing", owner_label=owner_label)
            private_envelope, wrapped_dek, kek_version = seal_private_key(
                result.private_key_der,
                settings.key_kek_v1,
                UserKeyContext(purpose="signing", owner_id=owner_id, key_id=key_id),
            )
        except CryptoExtError as exc:
            raise DomainError(exc.code) from exc
        result_private = (private_envelope, wrapped_dek, kek_version)

    _lock_active_accounts(db, owner_id, exclusive=True)
    previous = _latest_key(db, owner_id, purpose)
    now = now_utc()
    if previous and previous.status == "active" and as_utc(previous.expires_at) > now:
        return previous
    if (previous.id if previous else None) != previous_id:
        raise DomainError("conflict")
    if previous and previous.status == "active":
        previous.status = "retired"
        previous.retired_at = now
        db.flush()
    if purpose == "encryption":
        key = UserKey(
            id=key_id, owner_id=owner_id, purpose=purpose, algorithm="RSA", key_size=2048,
            public_key_pem=result.public_key_pem, fingerprint=result.fingerprint,
            vault_key_ref=result.reference, expires_at=now + timedelta(days=365),
            private_key_envelope=result.private_key_envelope,
            private_key_wrapped_dek=result.private_key_wrapped_dek,
            private_key_kek_version=result.private_key_kek_version,
        )
    else:
        private_envelope, wrapped_dek, kek_version = result_private
        key = UserKey(
            id=key_id, owner_id=owner_id, purpose=purpose, algorithm=result.algorithm,
            key_size=result.key_size, public_key_pem=result.public_key_pem,
            fingerprint=result.fingerprint, vault_key_ref=f"local/keys/{key_id}",
            certificate_der=result.certificate_der, expires_at=result.expires_at,
            private_key_envelope=private_envelope, private_key_wrapped_dek=wrapped_dek,
            private_key_kek_version=kek_version,
        )
    db.add(key)
    db.commit()
    return key


def revoke_key(db, owner_id, key_id):
    _lock_active_accounts(db, owner_id, exclusive=True)
    key = db.get(UserKey, key_id)
    if not key or key.owner_id != owner_id:
        raise DomainError("not_found")
    if key.status == "revoked":
        return
    key.status = "revoked"
    key.revoked_at = now_utc()
    key.private_key_envelope = None
    key.private_key_wrapped_dek = None
    key.private_key_kek_version = None
    if key.purpose == "encryption":
        rows = db.execute(
            live_grants_with_requests().add_columns(Publication.owner_id)
            .join(Publication, AccessRequest.publication_id == Publication.id)
            .where(AccessGrant.recipient_key_id == key_id)
        ).all()
        for grant, access, publisher_id in rows:
            close_grant(db, grant, access, publisher_id)
        db.flush()
        db.execute(
            update(AccessRequest).where(AccessRequest.recipient_key_id == key_id, AccessRequest.status == "pending")
            .values(status="closed", closed_at=now_utc())
        )
    db.commit()
