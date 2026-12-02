from __future__ import annotations

from contextlib import closing
from io import BytesIO

from fastapi.testclient import TestClient
from pypdf import PdfWriter
from sqlalchemy import select

from securebox.database import SessionLocal
from securebox.jobs.maintenance import cleanup_tombstones
from securebox.models import SignedArtifact
from .conftest import new_account
from .test_api import _wait_for_job


def _pdf_bytes() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    stream = BytesIO()
    writer.write(stream)
    return stream.getvalue()


def test_signing_keys_signed_copy_verification_and_cleanup(client):
    _, password, headers = new_account(client)
    key_response = client.post(
        "/api/v1/me/keys",
        headers=headers,
        json={"password": password, "purpose": "signing"},
    )
    assert key_response.status_code == 201, key_response.text
    key = key_response.json()
    assert key["purpose"] == "signing"
    assert "certificate_der" not in key
    assert client.get("/api/v1/me/keys?purpose=signing", headers=headers).json() == [key]

    upload = client.post(
        "/api/v1/files",
        headers=headers,
        files={"file": ("report.pdf", _pdf_bytes(), "application/pdf")},
    )
    assert upload.status_code == 202, upload.text
    item_id = upload.json()["item_id"]
    job = _wait_for_job(client, upload.json()["job_id"], headers)
    assert job["status"] == "complete", job

    signed = client.post(
        f"/api/v1/items/{item_id}/signatures",
        headers=headers,
        json={"password": password, "reason": "Assignment submission"},
    )
    assert signed.status_code == 201, signed.text
    artifact = signed.json()
    assert artifact["item_id"] == item_id
    assert artifact["signing_key_id"] == key["id"]
    assert client.get(f"/api/v1/items/{item_id}/signatures", headers=headers).json() == [artifact]

    download = client.get(f"/api/v1/signatures/{artifact['id']}/download", headers=headers)
    assert download.status_code == 200
    assert download.headers["content-type"] == "application/pdf"
    assert download.content.startswith(b"%PDF-")

    verified = client.get(f"/api/v1/signatures/{artifact['id']}/verify", headers=headers)
    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "valid"
    assert verified.json()["signer"]["identity_status"] == "known_securebox_key"
    assert verified.json()["signer"]["key_status"] == "active"

    revoke = client.post(
        f"/api/v1/me/keys/{key['id']}/revoke",
        headers=headers,
        json={"password": password},
    )
    assert revoke.status_code == 204, revoke.text
    after_revoke = client.get(f"/api/v1/signatures/{artifact['id']}/verify", headers=headers)
    assert after_revoke.status_code == 200
    assert after_revoke.json()["status"] == "valid"
    assert after_revoke.json()["signer"]["key_status"] == "revoked"

    with closing(TestClient(client.app)) as other:
        new_account(other)
        assert other.get(f"/api/v1/signatures/{artifact['id']}/download").status_code == 404

    object_key = artifact["id"]
    client.delete(f"/api/v1/items/{item_id}", headers=headers).raise_for_status()
    cleanup_tombstones(client.app.state.store)
    with SessionLocal() as db:
        assert db.scalar(select(SignedArtifact.id).where(SignedArtifact.id == artifact["id"])) is None
    try:
        client.app.state.store.get(object_key)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Signed PDF object remained after item cleanup")


def test_signing_requires_registered_signing_key(client):
    _, password, headers = new_account(client)
    upload = client.post(
        "/api/v1/files",
        headers=headers,
        files={"file": ("report.pdf", _pdf_bytes(), "application/pdf")},
    )
    assert upload.status_code == 202, upload.text
    job = _wait_for_job(client, upload.json()["job_id"], headers)
    assert job["status"] == "complete", job
    signed = client.post(
        f"/api/v1/items/{upload.json()['item_id']}/signatures",
        headers=headers,
        json={"password": password},
    )
    assert signed.status_code == 409
    assert signed.json()["error"]["code"] == "signing_key_required"
