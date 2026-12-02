from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings, get_settings
from ..database import get_db
from ..models import User
from ..security import (
    SESSION_COOKIE,
    Principal,
    authenticate_session,
    check_rate_limit,
    verify_csrf,
    verify_password,
)
from ..crypto_vault import LocalCryptoVaultClient
from ..vault import VaultClient, VaultOperations
from .errors import _deny

def _rate(db: Session, settings: Settings, subject: str, action: str, limit: int, seconds: int):
    allowed, retry = check_rate_limit(db, settings, subject, action, limit, seconds)
    db.commit()
    if not allowed:
        raise HTTPException(429, detail={"code": "rate_limited"}, headers={"Retry-After": str(retry)})


def _network(request: Request) -> str:
    return "network:" + (request.client.host if request.client else "unknown")


def _origin_matches(request: Request, settings: Settings) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        return False
    expected = settings.public_origin.rstrip("/") if settings.public_origin else f"{request.url.scheme}://{request.headers.get('host', '')}".rstrip("/")
    return hmac.compare_digest(origin.rstrip("/"), expected)


def _csrf(request: Request, db: Session, settings: Settings, principal: Principal, token: str | None):
    if not _origin_matches(request, settings) or not verify_csrf(db, principal, token):
        _deny(403, "session_check_failed")


def _principal(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Principal:
    principal = authenticate_session(db, request.cookies.get(SESSION_COOKIE))
    if not principal:
        _deny(401, "unauthenticated")
    _rate(db, settings, "user:" + principal.user_id, "api", 60, 60)
    db.commit()
    return principal


Database = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[Principal, Depends(_principal)]
AppSettings = Annotated[Settings, Depends(get_settings)]
Limit = Annotated[int, Query(ge=1, le=50)]
Cursor = Annotated[str | None, Query(max_length=96)]


def _mutation_user(
    request: Request, db: Database, actor: CurrentUser, settings: AppSettings,
    csrf_token: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
) -> Principal:
    _csrf(request, db, settings, actor, csrf_token)
    return actor


def get_vault(settings: AppSettings) -> VaultOperations:
    if settings.vault_url and settings.vault_token:
        return VaultClient(settings.vault_url, settings.vault_token)
    return LocalCryptoVaultClient(settings.key_kek_v1)


MutationUser = Annotated[Principal, Depends(_mutation_user)]
Vault = Annotated[VaultOperations, Depends(get_vault)]


def confirm_password(db: Session, settings: Settings, actor: Principal, password: str) -> None:
    _rate(db, settings, "user:" + actor.user_id, "sharing-confirm-password", 8, 60)
    password_hash = db.scalar(select(User.password_hash).where(User.id == actor.user_id, User.deleted_at.is_(None)))
    if not password_hash or not verify_password(password_hash, password):
        _deny(403, "reauthentication_failed")
