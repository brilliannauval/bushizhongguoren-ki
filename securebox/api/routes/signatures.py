from __future__ import annotations

import re
from urllib.parse import quote
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ...services import signatures
from ..dependencies import AppSettings, CurrentUser, Database, MutationUser, confirm_password
from ..signature_schemas import PdfVerificationSummary, SignPdfRequest, SignedArtifactSummary

router = APIRouter(prefix="/api/v1", tags=["signatures"])


@router.post("/items/{item_id}/signatures", status_code=201, response_model=SignedArtifactSummary)
def sign_item(
    item_id: UUID,
    body: SignPdfRequest,
    request: Request,
    db: Database,
    actor: MutationUser,
    settings: AppSettings,
) -> SignedArtifactSummary:
    confirm_password(db, settings, actor, body.password)
    return signatures.sign_item(
        db,
        settings,
        request.app.state.store,
        request.app.state.crypto,
        actor,
        str(item_id),
        body.reason,
    )


@router.get("/items/{item_id}/signatures", response_model=list[SignedArtifactSummary])
def list_signatures(item_id: UUID, db: Database, actor: CurrentUser) -> list[dict]:
    return signatures.list_item_signatures(db, actor.user_id, str(item_id))


@router.get("/signatures/{signature_id}/download")
def download_signature(
    signature_id: UUID,
    request: Request,
    db: Database,
    actor: CurrentUser,
    settings: AppSettings,
) -> Response:
    data, filename = signatures.download_signature(
        db, settings, request.app.state.store, actor.user_id, str(signature_id)
    )
    fallback = re.sub(r"[^A-Za-z0-9._-]", "_", filename)[:100] or "signed-document.pdf"
    disposition = f'attachment; filename="{fallback}"; filename*=UTF-8\'\'{quote(filename, safe="")}'
    return Response(
        content=data,
        media_type="application/pdf",
        headers={"Content-Disposition": disposition},
    )


@router.get("/signatures/{signature_id}/verify", response_model=PdfVerificationSummary)
def verify_signature(
    signature_id: UUID,
    request: Request,
    db: Database,
    actor: CurrentUser,
    settings: AppSettings,
) -> dict:
    return signatures.verify_signature(
        db, settings, request.app.state.store, actor.user_id, str(signature_id)
    )
