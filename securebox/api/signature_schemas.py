from __future__ import annotations

from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints

from .sharing_schemas import StrictModel, UTCDateTime


class SignPdfRequest(StrictModel):
    password: Annotated[str, StringConstraints(strip_whitespace=False, min_length=1, max_length=128)]
    reason: Annotated[str, StringConstraints(max_length=200)] = ""


class SignedArtifactSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    item_id: UUID
    signing_key_id: UUID
    signer_fingerprint: str
    reason: str | None
    size_bytes: int
    created_at: UTCDateTime


class SignerSummary(BaseModel):
    certificate_fingerprint: str
    claimed_name: str | None
    identity_status: Literal["known_securebox_key", "untrusted", "unknown"]
    key_status: str


class PdfVerificationSummary(BaseModel):
    status: Literal["valid", "modified", "invalid", "unsigned", "unsupported"]
    digest_match: bool | None
    cryptographic_signature_valid: bool | None
    covers_entire_document: bool | None
    signer: SignerSummary | None
    claimed_signing_time: str | None
    trusted_timestamp: bool
