from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from threading import Barrier, Event
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from securebox import security
from securebox.api.dependencies import get_vault
from securebox.crypto_vault import LocalCryptoVaultClient
from securebox.api.routes.sharing import ACCESS_REQUESTS_PER_MINUTE
from securebox.database import SessionLocal
from securebox.domain.errors import DomainError
from securebox.jobs.maintenance import cleanup_tombstones, expire_old_items
from securebox.models import AccessGrant, AccessRequest, Item, ObjectCleanup, Publication, User, UserKey, now_utc
from securebox.services import sharing
from securebox.vault import SealedShare, VaultKey, encode_bytes

from .conftest import new_account, png_bytes
from .test_api import _wait_for_job

CATALOG = "/api/v1/publications"
MY_PUBLICATIONS = "/api/v1/me/publications"
INCOMING = "/api/v1/requests/incoming"
OUTGOING = "/api/v1/requests/outgoing"
PURPOSE = {"purpose": "Review the lab result"}
FILENAME = "private-original.png"
ACCOUNT_PASSWORD = "correct horse battery staple"


def _upload_image(client, headers):
    uploaded = client.post(
        "/api/v1/files", headers=headers, files={"file": (FILENAME, png_bytes(), "image/png")},
    ).raise_for_status().json()
    result = _wait_for_job(client, uploaded["job_id"], headers)
    assert result["status"] == "complete", result
    return uploaded["item_id"]


def _publication_payload(item_id, **fields):
    return {
        "item_id": item_id,
        "title": "Lab image",
        "description": "Synthetic example",
        "category": "image",
        "keywords": ["microscopy"],
        "status": "published",
        **fields,
    }


def _add_key(username, **overrides):
    with SessionLocal.begin() as db:
        owner_id = db.scalar(select(User.id).where(User.username == username))
        key = UserKey(**{
            "owner_id": owner_id,
            "purpose": "encryption",
            "algorithm": "RSA",
            "key_size": 2048,
            "public_key_pem": "fixture public key metadata",
            "fingerprint": uuid4().hex + uuid4().hex,
            "vault_key_ref": f"fixture/{uuid4()}",
            "expires_at": now_utc() + timedelta(days=1),
            **overrides,
        })
        db.add(key)
    return key.id


@pytest.fixture
def publisher(client):
    username, _, headers = new_account(client)
    return username, headers, _upload_image(client, headers)


@pytest.fixture
def reader(client):
    with closing(TestClient(client.app)) as session:
        username, _, headers = new_account(session)
        _add_key(username)
        yield session, username, headers


@pytest.fixture
def publication(client, publisher):
    _, headers, item_id = publisher
    return client.post(
        CATALOG, headers=headers, json=_publication_payload(item_id),
    ).raise_for_status().json()


def test_catalog_keeps_drafts_and_original_file_private(client, publisher, reader):
    owner_name, owner_headers, item_id = publisher
    other, _, other_headers = reader
    payload = _publication_payload(item_id)
    del payload["status"]
    draft = client.post(CATALOG, headers=owner_headers, json=payload).raise_for_status().json()
    assert draft["status"] == "draft"
    detail = f"{CATALOG}/{draft['id']}"
    assert client.get(detail).raise_for_status().json()["item_id"] == item_id
    assert client.get(MY_PUBLICATIONS).raise_for_status().json()["items"] == [draft]
    assert client.get(MY_PUBLICATIONS, params={"item_id": item_id}).raise_for_status().json()["items"] == [draft]
    assert client.get(MY_PUBLICATIONS, params={"item_id": str(uuid4())}).raise_for_status().json()["items"] == []
    assert other.get(MY_PUBLICATIONS, params={"item_id": item_id}).raise_for_status().json()["items"] == []
    assert other.get(MY_PUBLICATIONS).raise_for_status().json()["items"] == []
    assert other.get(CATALOG).raise_for_status().json()["items"] == []
    assert other.get(detail).status_code == 404
    assert other.post(f"{detail}/requests", headers=other_headers, json=PURPOSE).status_code == 404

    published = client.patch(detail, headers=owner_headers, json={"status": "published"}).raise_for_status().json()
    catalog = other.get(CATALOG, params={"q": "MICROSCOPY", "category": "image"}).raise_for_status().json()
    summary = other.get(detail).raise_for_status().json()
    assert catalog == {"items": [summary], "next_cursor": None}
    assert summary == {
        "id": draft["id"],
        "title": "Lab image",
        "description": "Synthetic example",
        "category": "image",
        "keywords": ["microscopy"],
        "content_kind": "image",
        "publisher_username": owner_name,
        "signed": False,
        "published_at": published["published_at"],
    }
    assert other.get(CATALOG, params={"q": FILENAME}).raise_for_status().json()["items"] == []
    assert other.get(CATALOG, params={"category": "video"}).raise_for_status().json()["items"] == []
    assert other.get(f"/api/v1/items/{item_id}").status_code == 404
    assert other.get(f"/api/v1/items/{item_id}/variants/aes/download").status_code == 404


def test_publication_mutations_require_owner_and_csrf(client, publisher, reader, publication):
    _, headers, item_id = publisher
    other, _, other_headers = reader
    detail = f"{CATALOG}/{publication['id']}"
    payload = _publication_payload(item_id)

    with closing(TestClient(client.app)) as anonymous:
        assert anonymous.get(CATALOG).status_code == 401
        assert anonymous.get(detail).status_code == 401
        assert anonymous.post(CATALOG, json=payload).status_code == 401

    assert client.patch(detail, json={"title": "Missing CSRF"}).status_code == 403
    assert client.delete(detail, headers={**headers, "Origin": "https://other.invalid"}).status_code == 403
    assert other.post(CATALOG, headers=other_headers, json=payload).status_code == 404
    assert other.patch(detail, headers=other_headers, json={"title": "Foreign edit"}).status_code == 404
    assert other.delete(detail, headers=other_headers).status_code == 404
    assert client.get(detail).raise_for_status().json() == publication


def test_publication_validation_and_duplicate_item(client, publisher, publication):
    _, headers, item_id = publisher
    detail = f"{CATALOG}/{publication['id']}"
    duplicate = client.post(CATALOG, headers=headers, json=_publication_payload(item_id))
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "publication_exists"

    wrong_category = client.patch(detail, headers=headers, json={"category": "research_paper"})
    assert wrong_category.status_code == 400
    assert wrong_category.json()["error"]["code"] == "invalid_request"
    for payload in (
        {"title": " "}, {"description": None}, {"keywords": ["tag"] * 11},
        {"item_id": item_id}, {"title": "Invalid\x00title"},
    ):
        response = client.patch(detail, headers=headers, json=payload)
        assert response.status_code == 422, response.text
    assert client.get(detail).raise_for_status().json() == publication


def test_access_requests_are_scoped_and_reopen_on_new_publication_version(client, publisher, reader, publication):
    owner_name, owner_headers, _ = publisher
    other, reader_name, reader_headers = reader
    detail = f"{CATALOG}/{publication['id']}"
    request_path = f"{detail}/requests"

    assert client.post(request_path, headers=owner_headers, json=PURPOSE).status_code == 404
    assert other.post(request_path, json=PURPOSE).status_code == 403
    assert other.post(request_path, headers=reader_headers, json={"purpose": " "}).status_code == 422
    access = other.post(request_path, headers=reader_headers, json=PURPOSE).raise_for_status().json()
    assert access["status"] == "pending"
    assert access["counterpart_username"] == owner_name
    assert access["publication_version"] == 1
    duplicate = other.post(request_path, headers=reader_headers, json=PURPOSE)
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "request_already_open"

    reject_path = f"/api/v1/requests/{access['id']}/reject"
    assert other.post(reject_path, headers=reader_headers).status_code == 404
    assert client.post(reject_path).status_code == 403
    assert client.get(INCOMING).raise_for_status().json()["items"] == [
        {**access, "counterpart_username": reader_name},
    ]
    assert other.get(INCOMING).raise_for_status().json()["items"] == []
    assert client.get(OUTGOING).raise_for_status().json()["items"] == []
    rejected = client.post(reject_path, headers=owner_headers).raise_for_status().json()
    assert rejected["status"] == "rejected"
    assert rejected["responded_at"] is not None
    assert client.post(reject_path, headers=owner_headers).status_code == 409

    pending = other.post(request_path, headers=reader_headers, json=PURPOSE).raise_for_status().json()
    edited = client.patch(detail, headers=owner_headers, json={"title": "Revised title"}).raise_for_status().json()
    assert edited["version"] == 1
    assert client.delete(detail, headers=owner_headers).status_code == 204
    assert client.delete(detail, headers=owner_headers).status_code == 204
    assert other.get(detail).status_code == 404
    assert other.post(request_path, headers=reader_headers, json=PURPOSE).status_code == 404

    reopened = client.patch(detail, headers=owner_headers, json={"status": "published"}).raise_for_status().json()
    assert reopened["version"] == 2
    assert client.post(f"/api/v1/requests/{pending['id']}/reject", headers=owner_headers).status_code == 404
    current = other.post(request_path, headers=reader_headers, json=PURPOSE).raise_for_status().json()
    assert current["publication_version"] == 2
    history = other.get(OUTGOING).raise_for_status().json()
    assert {row["id"]: row["status"] for row in history["items"]} == {
        access["id"]: "rejected", pending["id"]: "closed", current["id"]: "pending",
    }
    first = other.get(OUTGOING, params={"limit": 1}).raise_for_status().json()
    assert first["items"] == history["items"][:1]
    assert first["next_cursor"]
    remaining = other.get(OUTGOING, params={"cursor": first["next_cursor"]}).raise_for_status().json()
    assert remaining == {"items": history["items"][1:], "next_cursor": None}


def test_access_request_requires_and_pins_the_requesters_active_encryption_key(client, publisher, publication):
    owner, _, _ = publisher
    foreign_id = _add_key(owner)
    path = f"{CATALOG}/{publication['id']}/requests"
    with closing(TestClient(client.app)) as other:
        username, _, headers = new_account(other)
        _add_key(username, purpose="signing", certificate_der=b"fixture certificate")
        expired_id = _add_key(username, expires_at=now_utc() - timedelta(seconds=1))
        denied = other.post(path, headers=headers, json=PURPOSE)
        assert denied.status_code == 409
        assert denied.json()["error"]["code"] == "recipient_key_required"
        assert other.get(OUTGOING).raise_for_status().json()["items"] == []

        with SessionLocal.begin() as db:
            db.get(UserKey, expired_id).status = "retired"
        key_id = _add_key(username)
        assert other.post(path, headers=headers, json={**PURPOSE, "recipient_key_id": foreign_id}).status_code == 422
        access = other.post(path, headers=headers, json=PURPOSE).raise_for_status().json()

        with SessionLocal.begin() as db:
            db.get(UserKey, key_id).status = "retired"
        replacement_id = _add_key(username)
        with SessionLocal() as db:
            assert db.get(AccessRequest, access["id"]).recipient_key_id == key_id != replacement_id


def test_catalog_pagination_uses_id_to_break_timestamp_ties(client, publisher, publication):
    _, headers, _ = publisher
    ids = [publication["id"]]
    for title in ("Lab's 100% complete", "Lab 1000 complete"):
        item_id = _upload_image(client, headers)
        response = client.post(CATALOG, headers=headers, json=_publication_payload(item_id, title=title))
        ids.append(response.raise_for_status().json()["id"])
    with SessionLocal.begin() as db:
        db.execute(update(Publication).where(Publication.id.in_(ids)).values(
            published_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        ))

    expected = sorted(ids, reverse=True)
    first = client.get(CATALOG, params={"limit": 2}).raise_for_status().json()
    assert [row["id"] for row in first["items"]] == expected[:2]
    assert first["next_cursor"]
    last = client.get(CATALOG, params={"limit": 2, "cursor": first["next_cursor"]}).raise_for_status().json()
    assert [row["id"] for row in last["items"]] == expected[2:]
    assert last["next_cursor"] is None
    assert client.get(CATALOG, params={"cursor": "invalid"}).status_code == 400
    assert client.get(CATALOG, params={"q": "Invalid\x00search"}).status_code == 422
    literal = client.get(CATALOG, params={"q": "100%"}).raise_for_status().json()
    assert [row["title"] for row in literal["items"]] == ["Lab's 100% complete"]
    quoted = client.get(CATALOG, params={"q": "Lab's"}).raise_for_status().json()
    assert quoted == literal


@pytest.mark.parametrize("target", ["item", "publisher", "requester", "expired_item"])
def test_deletion_hides_sharing_records_and_cleanup_removes_them(client, publisher, reader, publication, target):
    _, owner_headers, item_id = publisher
    other, _, reader_headers = reader
    publication_id = publication["id"]
    detail = f"{CATALOG}/{publication_id}"
    access = other.post(f"{detail}/requests", headers=reader_headers, json=PURPOSE).raise_for_status().json()
    object_key = str(uuid4())
    store = client.app.state.store
    store.put(object_key, b"synthetic encrypted grant")
    with SessionLocal.begin() as db:
        access_row = db.get(AccessRequest, access["id"])
        grant = AccessGrant(
            id=str(uuid4()), request_id=access_row.id, recipient_key_id=access_row.recipient_key_id,
            publication_version=access_row.publication_version, object_key=object_key, content_size_bytes=20,
            vault_sharing_key_ref="fixture/share", package_encrypted_key=b"synthetic wrapped key",
            expires_at=now_utc() + timedelta(minutes=5),
        )
        db.add(grant)

    if target == "requester":
        assert other.delete("/api/v1/me", headers=reader_headers).status_code == 204
        assert client.get(INCOMING).raise_for_status().json()["items"] == []
        assert client.get(detail).status_code == 200
    else:
        if target == "expired_item":
            with SessionLocal.begin() as db:
                item = db.get(Item, item_id)
                item.created_at -= timedelta(days=client.app.state.settings.item_ttl_days + 1)
            expire_old_items(client.app.state.settings, client.app.state.store)
        else:
            path = f"/api/v1/items/{item_id}" if target == "item" else "/api/v1/me"
            assert client.delete(path, headers=owner_headers).status_code == 204
        assert other.get(detail).status_code == 404
        assert other.get(CATALOG).raise_for_status().json()["items"] == []
        assert other.get(OUTGOING).raise_for_status().json()["items"] == []

    cleanup_tombstones(store)
    with SessionLocal() as db:
        assert db.get(AccessRequest, access["id"]) is None
        assert db.get(AccessGrant, grant.id) is None
        assert (db.get(UserKey, grant.recipient_key_id) is not None) == (target != "requester")
        assert (db.get(Publication, publication_id) is not None) == (target == "requester")
    with pytest.raises(FileNotFoundError):
        store.get(object_key)


def test_sqlite_unpublish_between_request_read_and_write(client, reader, publication, monkeypatch):
    other, _, headers = reader
    publication_id = publication["id"]
    create_request = sharing.request_access

    def unpublish_before_insert(db, selected_publication, requester_id, purpose):
        # Schedule the competing commit after the route has read the listing.
        with SessionLocal() as owner_db:
            sharing.unpublish(owner_db, owner_db.get(Publication, publication_id))
        return create_request(db, selected_publication, requester_id, purpose)

    with monkeypatch.context() as patch:
        patch.setattr(sharing, "request_access", unpublish_before_insert)
        response = other.post(f"{CATALOG}/{publication_id}/requests", headers=headers, json=PURPOSE)

    with SessionLocal() as db:
        requests = db.scalars(select(AccessRequest).where(AccessRequest.publication_id == publication_id)).all()
    assert response.status_code == 404, response.text
    assert not requests


def test_concurrent_double_click_creates_only_one_access_request(client, reader, publication):
    other, _, headers = reader
    session_token = other.cookies.get(security.SESSION_COOKIE)
    request_path = f"{CATALOG}/{publication['id']}/requests"
    started = Barrier(2)

    def send_request():
        with closing(TestClient(client.app)) as session:
            session.cookies.set(security.SESSION_COOKIE, session_token)
            started.wait(timeout=5)
            return session.post(request_path, headers=headers, json=PURPOSE)

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = [future.result(timeout=15) for future in (pool.submit(send_request), pool.submit(send_request))]
    assert sorted(response.status_code for response in responses) == [201, 409]
    duplicate = next(response for response in responses if response.status_code == 409)
    assert duplicate.json()["error"]["code"] == "request_already_open"
    history = other.get(OUTGOING).raise_for_status().json()
    created = next(response.json() for response in responses if response.status_code == 201)
    assert history == {"items": [created], "next_cursor": None}


def test_local_crypto_vault_sharing_roundtrip(client, publisher, monkeypatch):
    _, owner_headers, item_id = publisher
    local_vault = LocalCryptoVaultClient(client.app.state.settings.key_kek_v1)
    monkeypatch.setitem(client.app.dependency_overrides, get_vault, lambda: local_vault)

    publication = client.post(
        CATALOG, headers=owner_headers, json=_publication_payload(item_id),
    ).raise_for_status().json()

    with closing(TestClient(client.app)) as requester:
        requester_name, requester_password, requester_headers = new_account(requester)
        key_response = requester.post(
            "/api/v1/me/keys",
            headers=requester_headers,
            json={"password": requester_password, "purpose": "encryption"},
        )
        assert key_response.status_code == 201, key_response.text
        key_id = key_response.json()["id"]

        access = requester.post(
            f"{CATALOG}/{publication['id']}/requests",
            headers=requester_headers,
            json=PURPOSE,
        ).raise_for_status().json()
        assert access["status"] == "pending"

        approved = client.post(
            f"/api/v1/requests/{access['id']}/approve",
            headers={**owner_headers, "Idempotency-Key": str(uuid4())},
            json={"password": ACCOUNT_PASSWORD},
        ).raise_for_status().json()
        assert approved["status"] == "awaiting_key"
        grant_id = approved["grant_id"]

        package = client.get(f"/api/v1/grants/{grant_id}/export-key").raise_for_status().json()
        imported = requester.post(
            "/api/v1/grants/import-key",
            headers=requester_headers,
            json=package,
        )
        assert imported.status_code == 200, imported.text
        assert imported.json()["title"] == publication["title"]

        content = requester.get(f"/api/v1/grants/{grant_id}/content")
        assert content.status_code == 200, content.text
        assert content.content == png_bytes()

    with SessionLocal() as db:
        key = db.get(UserKey, key_id)
        grant = db.get(AccessGrant, grant_id)
        requester_id = db.scalar(select(User.id).where(User.username == requester_name))
        assert key.owner_id == requester_id
        assert key.private_key_envelope
        assert key.private_key_wrapped_dek
        assert key.private_key_kek_version == "KEY_KEK_V1"
        assert grant.sharing_key_envelope
        assert grant.sharing_key_wrapped_dek
        assert grant.sharing_key_kek_version == "KEY_KEK_V1"


def test_access_request_rate_limit_is_per_account_and_resets(client, reader, publication, monkeypatch):
    other, _, headers = reader
    request_path = f"{CATALOG}/{publication['id']}/requests"
    now = security.utcnow().replace(second=10, microsecond=0)
    monkeypatch.setattr(security, "utcnow", lambda: now)

    first = other.post(request_path, headers=headers, json=PURPOSE)
    assert first.status_code == 201
    for _ in range(ACCESS_REQUESTS_PER_MINUTE - 1):
        assert other.post(request_path, headers=headers, json=PURPOSE).status_code == 409
    limited = other.post(request_path, headers=headers, json=PURPOSE)
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limited"
    assert limited.headers["Retry-After"] == "50"
    assert other.get(OUTGOING).status_code == 200

    with closing(TestClient(client.app)) as another:
        username, _, another_headers = new_account(another)
        _add_key(username)
        assert another.post(request_path, headers=another_headers, json=PURPOSE).status_code == 201

    now += timedelta(seconds=50)
    assert other.post(request_path, headers=headers, json=PURPOSE).status_code == 409


class FakeVault:
    def __init__(self):
        self.prepared = {}

    def create_key(self, owner_id, key_id):
        return VaultKey(f"keys/{key_id}", "fixture public key metadata", key_id.replace("-", "") * 2)

    def prepare_share(self, context, recipient_key_ref, expires_at, plaintext):
        grant_id = context["grant_id"]
        payload = SealedShare(f"shares/{grant_id}", b"sealed:" + plaintext[::-1], uuid4().bytes * 16)
        self.prepared[payload.key_reference] = (context, recipient_key_ref, payload)
        return payload

    def validate_package(self, context, recipient_key_ref, sharing_key_ref, encrypted_key):
        expected_context, expected_recipient, payload = self.prepared[sharing_key_ref]
        return (context, recipient_key_ref, encrypted_key) == (expected_context, expected_recipient, payload.encrypted_key)

    def open_share(self, context, sharing_key_ref, ciphertext):
        expected_context, _, payload = self.prepared[sharing_key_ref]
        assert (context, ciphertext) == (expected_context, payload.ciphertext)
        return ciphertext[len(b"sealed:"):][::-1]


@pytest.fixture
def fake_vault(client, monkeypatch):
    vault = FakeVault()
    monkeypatch.setitem(client.app.dependency_overrides, get_vault, lambda: vault)
    return vault


@pytest.fixture
def grant_request(reader, publication):
    other, _, headers = reader
    return other.post(f"{CATALOG}/{publication['id']}/requests", headers=headers, json=PURPOSE).raise_for_status().json()


def _approve(client, owner_headers, request_id, retry_key):
    return client.post(
        f"/api/v1/requests/{request_id}/approve",
        headers={**owner_headers, "Idempotency-Key": retry_key},
        json={"password": ACCOUNT_PASSWORD},
    )


def test_register_key_through_vault_and_reuse_active_key(client, fake_vault):
    _, _, headers = new_account(client)
    body = {"password": ACCOUNT_PASSWORD, "purpose": "encryption"}
    key = client.post("/api/v1/me/keys", headers=headers, json=body).raise_for_status().json()
    assert key["status"] == "active" and "vault_key_ref" not in key
    assert client.post("/api/v1/me/keys", headers=headers, json=body).raise_for_status().json() == key
    assert client.get("/api/v1/me/keys").raise_for_status().json() == [key]


@pytest.mark.parametrize("finish", ["revoke", "unpublish", "expire", "revoke_key"])
def test_grant_opens_only_after_recipient_import(client, publisher, reader, publication, grant_request, fake_vault, finish):
    _, owner_headers, item_id = publisher
    other, _, reader_headers = reader
    retry_key = str(uuid4())
    request_id = grant_request["id"]
    approved = _approve(client, owner_headers, request_id, retry_key).raise_for_status().json()
    grant_id = approved["grant_id"]
    path = f"/api/v1/grants/{grant_id}"
    assert approved["status"] == "awaiting_key"
    assert other.get(OUTGOING).raise_for_status().json()["items"][0]["grant_id"] == grant_id
    assert _approve(client, owner_headers, request_id, retry_key).raise_for_status().json()["grant_id"] == grant_id
    assert len(fake_vault.prepared) == 1

    assert other.get(f"{path}/content").json()["error"]["code"] == "grant_locked"
    assert other.get("/api/v1/me/shared").json()["items"] == []
    assert other.get(f"{path}/export-key").status_code == 404
    package = client.get(f"{path}/export-key").raise_for_status().json()
    assert client.post("/api/v1/grants/import-key", headers=owner_headers, json=package).status_code == 404
    bad_package = {**package, "publication_version": package["publication_version"] + 1}
    assert other.post("/api/v1/grants/import-key", headers=reader_headers, json=bad_package).status_code == 422
    wrong_ciphertext = {**package, "encrypted_key": encode_bytes(bytes(256))}
    invalid = other.post("/api/v1/grants/import-key", headers=reader_headers, json=wrong_ciphertext)
    assert invalid.status_code == 422
    assert invalid.json()["error"]["code"] == "invalid_package"
    assert other.get(f"{path}/content").json()["error"]["code"] == "grant_locked"

    shared = other.post("/api/v1/grants/import-key", headers=reader_headers, json=package).raise_for_status().json()
    assert shared["status"] == "active"
    assert other.post("/api/v1/grants/import-key", headers=reader_headers, json=package).raise_for_status().json() == shared
    assert other.get("/api/v1/me/shared").json()["items"] == [shared]
    assert other.get(f"{path}/content").raise_for_status().content == png_bytes()
    assert other.get(f"/api/v1/items/{item_id}/variants/aes/download").status_code == 404

    if finish == "revoke":
        client.post(f"{path}/revoke", headers=owner_headers).raise_for_status()
    elif finish == "unpublish":
        client.delete(f"{CATALOG}/{publication['id']}", headers=owner_headers).raise_for_status()
    elif finish == "revoke_key":
        response = other.post(
            f"/api/v1/me/keys/{package['recipient_key_id']}/revoke", headers=reader_headers,
            json={"password": ACCOUNT_PASSWORD},
        )
        assert response.status_code == 204, response.text
    else:
        with SessionLocal.begin() as db:
            db.get(AccessGrant, grant_id).expires_at = now_utc() - timedelta(seconds=1)

    assert other.get(f"{path}/content").json()["error"]["code"] == "grant_inactive"
    assert other.get("/api/v1/me/shared").json()["items"] == []
    cleanup_tombstones(client.app.state.store)
    with SessionLocal() as db:
        grant = db.get(AccessGrant, grant_id)
        assert grant.status == ("expired" if finish == "expire" else "revoked")
        assert not grant.object_key
    with pytest.raises(FileNotFoundError):
        client.app.state.store.get(grant_id)


def test_approval_checks_publisher_password_and_idempotency_scope(
    client, publisher, reader, publication, grant_request, fake_vault,
):
    _, owner_headers, _ = publisher
    other, _, reader_headers = reader
    request_id, retry_key = grant_request["id"], str(uuid4())
    assert _approve(other, reader_headers, request_id, retry_key).status_code == 404
    bad_password = client.post(
        f"/api/v1/requests/{request_id}/approve",
        headers={**owner_headers, "Idempotency-Key": retry_key},
        json={"password": "incorrect fixture password"},
    )
    assert bad_password.status_code == 403
    assert bad_password.json()["error"]["code"] == "reauthentication_failed"
    assert not fake_vault.prepared

    _approve(client, owner_headers, request_id, retry_key).raise_for_status()
    different_key = _approve(client, owner_headers, request_id, str(uuid4()))
    assert different_key.status_code == 409
    assert different_key.json()["error"]["code"] == "idempotency_conflict"

    with closing(TestClient(client.app)) as another:
        username, _, headers = new_account(another)
        _add_key(username)
        second = another.post(
            f"{CATALOG}/{publication['id']}/requests", headers=headers, json=PURPOSE,
        ).raise_for_status().json()
    reused_key = _approve(client, owner_headers, second["id"], retry_key)
    assert reused_key.status_code == 409
    assert reused_key.json()["error"]["code"] == "idempotency_conflict"
    assert len(fake_vault.prepared) == 1
    with SessionLocal() as db:
        assert db.get(AccessRequest, second["id"]).status == "pending"
        assert db.scalar(select(AccessGrant).where(AccessGrant.request_id == second["id"])) is None


def test_import_cannot_activate_a_grant_revoked_during_vault_validation(
    client, publisher, reader, grant_request, fake_vault, monkeypatch,
):
    _, owner_headers, _ = publisher
    other, _, reader_headers = reader
    grant_id = _approve(
        client, owner_headers, grant_request["id"], str(uuid4()),
    ).raise_for_status().json()["grant_id"]
    path = f"/api/v1/grants/{grant_id}"
    package = client.get(f"{path}/export-key").raise_for_status().json()
    validate = fake_vault.validate_package

    def validate_then_revoke(*args):
        assert validate(*args)
        client.post(f"{path}/revoke", headers=owner_headers).raise_for_status()
        return True

    monkeypatch.setattr(fake_vault, "validate_package", validate_then_revoke)
    response = other.post("/api/v1/grants/import-key", headers=reader_headers, json=package)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "grant_inactive"
    assert other.get("/api/v1/me/shared").raise_for_status().json()["items"] == []
    with SessionLocal() as db:
        grant = db.get(AccessGrant, grant_id)
        assert grant.status == "revoked"
        assert grant.activated_at is None


def test_concurrent_approval_reserves_only_one_grant(client, publisher, grant_request, fake_vault, monkeypatch):
    _, headers, _ = publisher
    preparation_started = Event()
    release_preparation = Event()
    prepare = fake_vault.prepare_share

    def pause_prepare(*args):
        preparation_started.set()
        if not release_preparation.wait(timeout=10):
            raise RuntimeError("Timed out waiting for the second request")
        return prepare(*args)

    monkeypatch.setattr(fake_vault, "prepare_share", pause_prepare)
    retry_key, request_id = str(uuid4()), grant_request["id"]
    with closing(TestClient(client.app, cookies=dict(client.cookies))) as another_owner:
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(_approve, another_owner, headers, request_id, retry_key)
            try:
                assert preparation_started.wait(timeout=10)
                response = _approve(client, headers, request_id, retry_key)
                assert response.status_code == 409
                assert response.json()["error"]["code"] == "operation_in_progress"
            finally:
                release_preparation.set()
            first_grant = first.result(timeout=10).raise_for_status().json()["grant_id"]
    assert _approve(client, headers, request_id, retry_key).raise_for_status().json()["grant_id"] == first_grant
    assert len(fake_vault.prepared) == 1


@pytest.mark.parametrize("failure", ["vault", "storage"])
def test_failed_approval_leaves_request_retryable(client, publisher, grant_request, fake_vault, monkeypatch, failure):
    _, headers, _ = publisher
    store = client.app.state.store
    put = store.put
    interrupted_writes = []

    def offline(*args):
        raise DomainError("vault_unavailable")

    def interrupted_write(key, data):
        put(key, data)
        interrupted_writes.append(key)
        raise OSError("Simulated interrupted object write")

    request_id, retry_key = grant_request["id"], str(uuid4())
    with monkeypatch.context() as patch:
        if failure == "vault":
            patch.setattr(fake_vault, "prepare_share", offline)
        else:
            patch.setattr(store, "put", interrupted_write)
        response = _approve(client, headers, request_id, retry_key)
        assert response.status_code == 503
        expected = "vault_unavailable" if failure == "vault" else "service_unavailable"
        assert response.json()["error"]["code"] == expected

    if failure == "storage":
        assert len(interrupted_writes) == 1
    assert client.get(INCOMING).raise_for_status().json()["items"][0]["status"] == "pending"
    with SessionLocal() as db:
        assert db.scalar(select(AccessGrant).where(AccessGrant.request_id == request_id)) is None
        if interrupted_writes:
            assert db.get(ObjectCleanup, interrupted_writes[0]) is not None
    retried = _approve(client, headers, request_id, retry_key).raise_for_status().json()
    assert retried["status"] == "awaiting_key"
    if interrupted_writes:
        assert retried["grant_id"] != interrupted_writes[0]
        cleanup_tombstones(store)
        with pytest.raises(FileNotFoundError):
            store.get(interrupted_writes[0])
        assert store.get(retried["grant_id"])
