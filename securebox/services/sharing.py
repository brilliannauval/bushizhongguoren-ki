from datetime import datetime, timezone
from sqlite3 import SQLITE_BUSY, SQLITE_LOCKED
from uuid import UUID

from sqlalchemy import Text, cast, or_, select, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, aliased

from ..config import Settings
from ..domain.errors import DomainError
from ..models import AccessGrant, AccessRequest, Item, Publication, User, UserKey, now_utc
from ..security import Principal
from .grant_lifecycle import close_grant, live_grants_with_requests
from .items import _metadata, _owned_item


_CATEGORY_KINDS = {
    "research_paper": {"pdf"},
    "document": {"pdf", "docx", "xlsx"},
    "dataset": {"xlsx"},
    "image": {"image"},
    "video": {"video"},
}


def _page(db: Session, query, model, date_column, limit: int, cursor: str | None):
    if cursor:
        try:
            timestamp, row_id = cursor.split("~", 1)
            timestamp = datetime.fromisoformat(timestamp)
            if timestamp.tzinfo is not None:
                timestamp = timestamp.astimezone(timezone.utc)
            else:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            row_id = str(UUID(row_id))
        except (ValueError, OverflowError) as exc:
            raise DomainError("invalid_request") from exc
        query = query.where(or_(date_column < timestamp, (date_column == timestamp) & (model.id < row_id)))

    rows = db.execute(query.order_by(date_column.desc(), model.id.desc()).limit(limit + 1)).all()
    next_cursor = None
    if len(rows) > limit:
        last = rows[limit - 1][0]
        next_cursor = f"{getattr(last, date_column.key).isoformat()}~{last.id}"
    return rows[:limit], next_cursor


def _publication_query():
    return (
        select(Publication, User.username)
        .join(Item, Publication.item_id == Item.id)
        .join(User, Publication.owner_id == User.id)
        .where(Item.status == "complete", User.deleted_at.is_(None))
    )


def list_publications(db, limit, cursor, *, owner_id=None, item_id=None, search=None, category=None):
    query = _publication_query()
    if owner_id is not None:
        query = query.where(Publication.owner_id == owner_id)
        if item_id is not None:
            query = query.where(Publication.item_id == item_id)
        return _page(db, query, Publication, Publication.updated_at, limit, cursor)

    query = query.where(Publication.status == "published")
    if category:
        query = query.where(Publication.category == category)
    if search:
        query = query.where(or_(
            Publication.title.icontains(search, autoescape=True),
            Publication.description.icontains(search, autoescape=True),
            User.username.icontains(search, autoescape=True),
            cast(Publication.keywords, Text).icontains(search, autoescape=True),
        ))
    return _page(db, query, Publication, Publication.published_at, limit, cursor)


def get_publication(db, publication_id, actor_id, *, for_owner=False, lock=False):
    scope = Publication.owner_id == actor_id
    if not for_owner:
        scope = or_(scope, Publication.status == "published")
    query = _publication_query().where(Publication.id == publication_id, scope)
    if lock:
        query = query.with_for_update(of=Publication).execution_options(populate_existing=True)
    row = db.execute(query).one_or_none()
    if row is None:
        raise DomainError("not_found")
    return row


def _check_category(category, content_kind):
    if content_kind not in _CATEGORY_KINDS[category]:
        raise DomainError("invalid_request")


def _lock_active_accounts(db: Session, *user_ids: str, exclusive: bool = False) -> None:
    # SQLite ignores FOR UPDATE. Reserve its writer before checking live state.
    if db.get_bind().dialect.name == "sqlite":
        try:
            db.connection().exec_driver_sql("BEGIN IMMEDIATE")
        except OperationalError as exc:
            error_code = getattr(exc.orig, "sqlite_errorcode", 0)
            if (error_code & 0xff) in (SQLITE_BUSY, SQLITE_LOCKED):
                raise DomainError("service_unavailable") from exc
            raise
    # PostgreSQL account deletion locks these rows exclusively. Shared locks
    # let independent publications of the same owner process in parallel.
    active_ids = db.scalars(
        select(User.id)
        .where(User.id.in_(user_ids), User.deleted_at.is_(None))
        .order_by(User.id)
        .with_for_update(read=not exclusive)
    ).all()
    if set(active_ids) != set(user_ids):
        raise DomainError("not_found")


def create_publication(
    db: Session, principal: Principal, settings: Settings, item_id: str, fields: dict,
) -> Publication:
    _lock_active_accounts(db, principal.user_id)
    item = _owned_item(db, principal, item_id)
    if item.kind != "file" or item.status != "complete":
        raise DomainError("item_not_ready")
    content_kind = _metadata(item, settings).get("kind")
    _check_category(fields["category"], content_kind)
    publication = Publication(item_id=item.id, owner_id=principal.user_id, content_kind=content_kind, **fields)
    if publication.status == "published":
        publication.published_at = now_utc()
    db.add(publication)
    _commit_new(db, "publication_exists")
    return publication


def update_publication(db: Session, publication: Publication, fields: dict) -> None:
    _lock_active_accounts(db, publication.owner_id)
    publication, _ = get_publication(db, publication.id, publication.owner_id, for_owner=True, lock=True)
    _check_category(fields.get("category", publication.category), publication.content_kind)
    if fields.get("status") == "published" and publication.status != "published":
        if publication.status == "unpublished":
            publication.version += 1
        publication.published_at = now_utc()
    for field, value in fields.items():
        setattr(publication, field, value)
    db.commit()


def unpublish(db: Session, publication: Publication) -> None:
    _lock_active_accounts(db, publication.owner_id)
    publication, _ = get_publication(db, publication.id, publication.owner_id, for_owner=True, lock=True)
    if publication.status == "unpublished":
        return
    publication.status = "unpublished"
    for grant, access in db.execute(
        live_grants_with_requests().where(AccessRequest.publication_id == publication.id)
    ).all():
        close_grant(db, grant, access, publication.owner_id)
    db.flush()
    db.execute(
        update(AccessRequest)
        .where(AccessRequest.publication_id == publication.id, AccessRequest.status == "pending")
        .values(status="closed", closed_at=now_utc())
    )
    db.commit()


def _commit_new(db, duplicate_code):
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise DomainError(duplicate_code) from exc


def request_access(db: Session, publication: Publication, requester_id: str, purpose: str) -> AccessRequest:
    if publication.status != "published" or publication.owner_id == requester_id:
        raise DomainError("not_found")
    version = publication.version
    _lock_active_accounts(db, publication.owner_id, requester_id)
    publication, _ = get_publication(db, publication.id, requester_id, lock=True)
    if publication.version != version:
        raise DomainError("conflict")
    recipient_key_id = db.scalar(
        select(UserKey.id).where(
            UserKey.owner_id == requester_id,
            UserKey.purpose == "encryption",
            UserKey.status == "active",
            UserKey.expires_at > now_utc(),
        ).with_for_update(read=True)
    )
    if recipient_key_id is None:
        raise DomainError("recipient_key_required")
    scope = (AccessRequest.publication_id == publication.id, AccessRequest.requester_id == requester_id)
    for grant, prior_request in db.execute(live_grants_with_requests().where(
        *scope, AccessGrant.expires_at <= now_utc(),
    )).all():
        close_grant(db, grant, prior_request, publication.owner_id, "expired")
    db.flush()
    db.execute(
        update(AccessRequest).where(
            *scope, AccessRequest.status == "pending", AccessRequest.recipient_key_id != recipient_key_id,
        ).values(status="closed", closed_at=now_utc())
    )
    access_request = AccessRequest(
        publication_id=publication.id,
        publication_version=publication.version,
        requester_id=requester_id,
        recipient_key_id=recipient_key_id,
        purpose=purpose,
    )
    db.add(access_request)
    _commit_new(db, "request_already_open")
    return access_request


def _access_query(*, incoming, include_grant=False):
    publisher = aliased(User)
    requester = aliased(User)
    counterpart = requester if incoming else publisher
    query = (
        select(AccessRequest, Publication.title, counterpart.username, Publication.status, Publication.version)
        .join(Publication, AccessRequest.publication_id == Publication.id)
        .join(Item, Publication.item_id == Item.id)
        .join(publisher, Publication.owner_id == publisher.id)
        .join(requester, AccessRequest.requester_id == requester.id)
        .where(Item.status == "complete", publisher.deleted_at.is_(None), requester.deleted_at.is_(None))
    )
    if include_grant:
        query = query.add_columns(AccessGrant).outerjoin(AccessGrant, AccessGrant.request_id == AccessRequest.id)
    return query


def list_requests(db, user_id, limit, cursor, *, incoming):
    scope = Publication.owner_id if incoming else AccessRequest.requester_id
    query = _access_query(incoming=incoming, include_grant=True).where(scope == user_id)
    return _page(db, query, AccessRequest, AccessRequest.requested_at, limit, cursor)


def lock_owner_request(db: Session, request_id: str, owner_id: str, *, exclusive=False):
    query = _access_query(incoming=True).where(
        AccessRequest.id == request_id,
        Publication.owner_id == owner_id,
        Publication.status == "published",
        AccessRequest.publication_version == Publication.version,
    )
    access_request = db.execute(query).one_or_none()
    if access_request is None:
        raise DomainError("not_found")
    _lock_active_accounts(db, owner_id, access_request[0].requester_id, exclusive=exclusive)
    query = query.with_for_update(of=Publication).execution_options(populate_existing=True)
    row = db.execute(query).one_or_none()
    if row is None:
        raise DomainError("not_found")
    return row


def reject_request(db: Session, request_id: str, owner_id: str):
    row = lock_owner_request(db, request_id, owner_id)
    access_request, title, requester, status, version = row
    if db.scalar(select(AccessGrant.id).where(AccessGrant.request_id == request_id, AccessGrant.status == "preparing")):
        raise DomainError("operation_in_progress")
    changed = db.execute(
        update(AccessRequest)
        .where(AccessRequest.id == request_id, AccessRequest.status == "pending")
        .values(status="rejected", responded_at=now_utc())
    )
    if not changed.rowcount:
        raise DomainError("conflict")
    db.commit()
    return access_request, title, requester, status, version
