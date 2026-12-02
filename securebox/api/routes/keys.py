from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Response

from ...models import UserKey, now_utc
from ...services import keys
from ...services.grant_lifecycle import as_utc
from ..dependencies import AppSettings, CurrentUser, Database, MutationUser, Vault, confirm_password
from ..sharing_schemas import KeyCreate, KeySummary, PasswordConfirmation

router = APIRouter(prefix="/api/v1", tags=["keys"])


def _summary(key: UserKey) -> KeySummary:
    result = KeySummary.model_validate(key)
    if key.status == "active" and as_utc(key.expires_at) <= now_utc():
        result.status = "expired"
    return result


@router.get("/me/keys")
def my_keys(db: Database, actor: CurrentUser, purpose: Literal["encryption", "signing"] = "encryption") -> list[KeySummary]:
    return [_summary(key) for key in keys.list_keys(db, actor.user_id, purpose=purpose)]


@router.post("/me/keys", status_code=201)
def register_key(body: KeyCreate, db: Database, actor: MutationUser, settings: AppSettings, vault: Vault) -> KeySummary:
    confirm_password(db, settings, actor, body.password)
    return _summary(keys.register_key(db, vault, actor.user_id, settings, purpose=body.purpose))


@router.get("/users/{user_id}/public-keys")
def public_keys(
    user_id: UUID, db: Database, _actor: CurrentUser, purpose: Literal["encryption", "signing"] = "encryption",
) -> list[KeySummary]:
    return [_summary(key) for key in keys.list_keys(db, str(user_id), purpose=purpose, active_only=True)]


@router.post("/me/keys/{key_id}/revoke", status_code=204)
def revoke_key(key_id: UUID, body: PasswordConfirmation, db: Database, actor: MutationUser, settings: AppSettings) -> Response:
    confirm_password(db, settings, actor, body.password)
    keys.revoke_key(db, actor.user_id, str(key_id))
    return Response(status_code=204)
