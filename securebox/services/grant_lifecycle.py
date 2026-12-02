from datetime import timedelta, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import aliased

from ..jobs.common import enqueue_object_cleanup
from ..models import AccessGrant, AccessRequest, Item, Publication, User, UserKey, now_utc

LIVE_GRANTS = ("preparing", "awaiting_key", "active")
APPROVAL_TIMEOUT = timedelta(minutes=2)


def as_utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def live_grants_with_requests():
    return (
        select(AccessGrant, AccessRequest)
        .join(AccessRequest, AccessGrant.request_id == AccessRequest.id)
        .where(AccessGrant.status.in_(LIVE_GRANTS))
        .order_by(AccessGrant.id)
        .with_for_update(of=AccessGrant)
        .execution_options(populate_existing=True)
    )


def close_grant(db, grant, access, owner_id, status="revoked"):
    if grant.status not in LIVE_GRANTS:
        return
    now = now_utc()
    enqueue_object_cleanup(db, [grant.object_key], owner_id)
    grant.status = status
    grant.revoked_at = now if status == "revoked" else None
    grant.object_key = None
    grant.package_encrypted_key = None
    grant.vault_sharing_key_ref = None
    grant.sharing_key_envelope = None
    grant.sharing_key_wrapped_dek = None
    grant.sharing_key_kek_version = None
    if access.status in ("pending", "approved"):
        access.status = "closed"
        access.closed_at = now


def clean_inactive_grants(db):
    owner = aliased(User)
    recipient = aliased(User)
    now = now_utc()
    unavailable = or_(
        Publication.status != "published", Publication.version != AccessGrant.publication_version,
        Item.status != "complete", owner.deleted_at.is_not(None), recipient.deleted_at.is_not(None),
        UserKey.status != "active", UserKey.expires_at <= now,
    )
    rows = db.execute(
        live_grants_with_requests().add_columns(Publication.owner_id, unavailable.label("unavailable"))
        .join(Publication, AccessRequest.publication_id == Publication.id)
        .join(Item, Publication.item_id == Item.id)
        .join(owner, Publication.owner_id == owner.id)
        .join(recipient, AccessRequest.requester_id == recipient.id)
        .join(UserKey, AccessGrant.recipient_key_id == UserKey.id)
        .where(or_(
            unavailable, AccessGrant.expires_at <= now,
            (AccessGrant.status == "preparing") & (AccessGrant.created_at <= now - APPROVAL_TIMEOUT),
        ))
    )
    for grant, access, owner_id, source_unavailable in rows.all():
        expired = as_utc(grant.expires_at) <= now
        if grant.status == "preparing" and not source_unavailable and not expired:
            enqueue_object_cleanup(db, [grant.object_key], owner_id)
            db.delete(grant)
        else:
            close_grant(db, grant, access, owner_id, "expired" if expired else "revoked")
