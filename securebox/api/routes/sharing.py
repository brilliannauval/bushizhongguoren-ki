from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, Response

from ...models import AccessGrant, AccessRequest, Publication, now_utc
from ...services import grants, sharing
from ...services.grant_lifecycle import as_utc
from ..dependencies import AppSettings, CurrentUser, Cursor, Database, Limit, MutationUser, Vault, _rate, confirm_password
from ..sharing_schemas import (
    AccessRequestCreate,
    AccessRequestSummary,
    Category,
    Page,
    PasswordConfirmation,
    PublicationCreate,
    PublicationDetails,
    PublicationSummary,
    PublicationUpdate,
)

router = APIRouter(prefix="/api/v1", tags=["sharing"])
ACCESS_REQUESTS_PER_MINUTE = 8


def _summary(publication: Publication, publisher: str) -> PublicationSummary:
    return PublicationSummary(
        id=publication.id, title=publication.title, description=publication.description,
        category=publication.category, keywords=publication.keywords,
        content_kind=publication.content_kind, publisher_username=publisher,
        published_at=publication.published_at,
    )


def _details(publication: Publication, publisher: str) -> PublicationDetails:
    return PublicationDetails(
        **_summary(publication, publisher).model_dump(),
        item_id=publication.item_id, status=publication.status, version=publication.version,
        updated_at=publication.updated_at,
    )


def _request_summary(
    access: AccessRequest, title: str, counterpart: str, publication_status: str, version: int,
    grant: AccessGrant | None = None,
) -> AccessRequestSummary:
    status = access.status
    if grant and grant.status != "preparing":
        status = grant.status
        if status in ("awaiting_key", "active") and as_utc(grant.expires_at) <= now_utc():
            status = "expired"
        elif status in ("awaiting_key", "active") and (publication_status != "published" or version != grant.publication_version):
            status = "revoked"
    else:
        grant = None
    if status == "pending" and (publication_status != "published" or access.publication_version != version):
        status = "closed"
    return AccessRequestSummary(
        id=access.id, publication_id=access.publication_id, publication_version=access.publication_version,
        title=title, counterpart_username=counterpart, purpose=access.purpose,
        status=status, requested_at=access.requested_at, responded_at=access.responded_at,
        grant_id=grant.id if grant else None, expires_at=grant.expires_at if grant else None,
    )


@router.get("/publications")
def list_publications(
    db: Database, _actor: CurrentUser, limit: Limit = 20, cursor: Cursor = None,
    q: Annotated[str | None, Query(max_length=100, pattern=r"^[^\x00]*$")] = None, category: Category | None = None,
) -> Page[PublicationSummary]:
    rows, next_cursor = sharing.list_publications(db, limit, cursor, search=q, category=category)
    return Page(items=[_summary(*row) for row in rows], next_cursor=next_cursor)


@router.get("/me/publications")
def my_publications(
    db: Database, actor: CurrentUser, limit: Limit = 20, cursor: Cursor = None, item_id: UUID | None = None,
) -> Page[PublicationDetails]:
    rows, next_cursor = sharing.list_publications(
        db, limit, cursor, owner_id=actor.user_id, item_id=str(item_id) if item_id else None,
    )
    return Page(items=[_details(*row) for row in rows], next_cursor=next_cursor)


@router.get("/publications/{publication_id}")
def get_publication(publication_id: UUID, db: Database, actor: CurrentUser) -> PublicationDetails | PublicationSummary:
    publication, publisher = sharing.get_publication(db, str(publication_id), actor.user_id)
    return _details(publication, publisher) if publication.owner_id == actor.user_id else _summary(publication, publisher)


@router.post("/publications", status_code=201)
def create_publication(body: PublicationCreate, db: Database, actor: MutationUser, settings: AppSettings) -> PublicationDetails:
    fields = body.model_dump(exclude={"item_id"})
    publication = sharing.create_publication(db, actor, settings, str(body.item_id), fields)
    return _details(publication, actor.username)


@router.patch("/publications/{publication_id}")
def edit_publication(publication_id: UUID, body: PublicationUpdate, db: Database, actor: MutationUser) -> PublicationDetails:
    publication, publisher = sharing.get_publication(db, str(publication_id), actor.user_id, for_owner=True)
    sharing.update_publication(db, publication, body.model_dump(exclude_unset=True))
    return _details(publication, publisher)


@router.delete("/publications/{publication_id}", status_code=204)
def unpublish(publication_id: UUID, db: Database, actor: MutationUser) -> Response:
    publication, _ = sharing.get_publication(db, str(publication_id), actor.user_id, for_owner=True)
    sharing.unpublish(db, publication)
    return Response(status_code=204)


@router.post("/publications/{publication_id}/requests", status_code=201)
def request_access(
    publication_id: UUID, body: AccessRequestCreate, db: Database, actor: MutationUser, settings: AppSettings,
) -> AccessRequestSummary:
    _rate(db, settings, "user:" + actor.user_id, "sharing-request", ACCESS_REQUESTS_PER_MINUTE, 60)
    publication, publisher = sharing.get_publication(db, str(publication_id), actor.user_id)
    access = sharing.request_access(db, publication, actor.user_id, body.purpose)
    return _request_summary(access, publication.title, publisher, publication.status, publication.version)


@router.get("/requests/incoming")
def incoming(db: Database, actor: CurrentUser, limit: Limit = 20, cursor: Cursor = None) -> Page[AccessRequestSummary]:
    rows, next_cursor = sharing.list_requests(db, actor.user_id, limit, cursor, incoming=True)
    return Page(items=[_request_summary(*row) for row in rows], next_cursor=next_cursor)


@router.get("/requests/outgoing")
def outgoing(db: Database, actor: CurrentUser, limit: Limit = 20, cursor: Cursor = None) -> Page[AccessRequestSummary]:
    rows, next_cursor = sharing.list_requests(db, actor.user_id, limit, cursor, incoming=False)
    return Page(items=[_request_summary(*row) for row in rows], next_cursor=next_cursor)


@router.post("/requests/{request_id}/reject")
def reject_request(request_id: UUID, db: Database, actor: MutationUser) -> AccessRequestSummary:
    return _request_summary(*sharing.reject_request(db, str(request_id), actor.user_id))


@router.post("/requests/{request_id}/approve")
def approve_request(
    request_id: UUID, body: PasswordConfirmation, request: Request,
    db: Database, actor: MutationUser, settings: AppSettings, vault: Vault,
    idempotency_key: Annotated[UUID, Header(alias="Idempotency-Key")],
) -> AccessRequestSummary:
    confirm_password(db, settings, actor, body.password)
    row = grants.approve(
        db, settings, request.app.state.store, request.app.state.crypto, vault,
        str(request_id), actor.user_id, str(idempotency_key),
    )
    return _request_summary(*row)
