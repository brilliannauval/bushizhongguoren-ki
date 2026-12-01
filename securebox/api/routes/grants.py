from base64 import b64decode
from urllib.parse import quote
from uuid import UUID

from fastapi import APIRouter, Request, Response

from ...services import grants
from ...services.items import _metadata
from ...vault import encode_bytes
from ..dependencies import AppSettings, CurrentUser, Cursor, Database, Limit, MutationUser, Vault, _rate
from ..sharing_schemas import KeyPackage, Page, SharedFile

router = APIRouter(prefix="/api/v1", tags=["grants"])


def _shared_file(record: grants.GrantRecord, settings: AppSettings) -> SharedFile:
    metadata = _metadata(record.item, settings)
    return SharedFile(
        id=record.grant.id, publication_id=record.publication.id, title=record.publication.title,
        content_type=metadata.get("content_type", "application/octet-stream"), expires_at=record.grant.expires_at,
    )


@router.get("/grants/{grant_id}/export-key")
def export_key(grant_id: UUID, db: Database, actor: CurrentUser) -> Response:
    fields, encrypted_key = grants.export_package(db, str(grant_id), actor.user_id)
    package = KeyPackage(**fields, encrypted_key=encode_bytes(encrypted_key))
    return Response(
        package.model_dump_json(), media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="securebox-access.sbkey"'},
    )


@router.post("/grants/import-key")
def import_key(body: KeyPackage, db: Database, actor: MutationUser, settings: AppSettings, vault: Vault) -> SharedFile:
    _rate(db, settings, "user:" + actor.user_id, "sharing-import", 10, 60)
    record = grants.import_package(db, vault, actor.user_id, body, b64decode(body.encrypted_key, validate=True))
    return _shared_file(record, settings)


@router.get("/me/shared")
def shared_files(
    db: Database, actor: CurrentUser, settings: AppSettings, limit: Limit = 20, cursor: Cursor = None,
) -> Page[SharedFile]:
    rows, next_cursor = grants.list_shared(db, actor.user_id, limit, cursor)
    return Page(items=[_shared_file(row, settings) for row in rows], next_cursor=next_cursor)


@router.get("/grants/{grant_id}/content")
def content(
    grant_id: UUID, request: Request, db: Database, actor: CurrentUser, settings: AppSettings, vault: Vault,
) -> Response:
    _rate(db, settings, "user:" + actor.user_id, "sharing-download", 10, 60)
    data, metadata = grants.read_content(db, settings, request.app.state.store, vault, actor.user_id, str(grant_id))
    filename = quote(metadata.get("original_filename") or "shared-file", safe="")
    return Response(
        data, media_type=metadata.get("content_type", "application/octet-stream"),
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{filename}"},
    )


@router.post("/grants/{grant_id}/revoke", status_code=204)
def revoke(grant_id: UUID, db: Database, actor: MutationUser) -> Response:
    grants.revoke(db, str(grant_id), actor.user_id)
    return Response(status_code=204)
