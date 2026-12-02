from datetime import datetime, timezone
from base64 import b64decode, b64encode
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from .schemas import StrictModel

Category = Literal["research_paper", "document", "dataset", "image", "video"]
PublishStatus = Literal["draft", "published"]
Title = Annotated[str, StringConstraints(min_length=1, max_length=160, pattern=r"^[^\x00]*$")]
Description = Annotated[str, StringConstraints(min_length=1, max_length=2000, pattern=r"^[^\x00]*$")]
Keyword = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=40, pattern=r"^[^\x00]*$")]
Keywords = Annotated[list[Keyword], Field(max_length=10)]
UTCDateTime = Annotated[datetime, AfterValidator(lambda value: value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc))]


class PublicationCreate(StrictModel):
    item_id: UUID
    title: Title
    description: Description
    category: Category
    keywords: Keywords = Field(default_factory=list)
    status: PublishStatus = "draft"


class PublicationUpdate(StrictModel):
    title: Title | None = None
    description: Description | None = None
    category: Category | None = None
    keywords: Keywords | None = None
    status: Literal["published"] | None = None

    @model_validator(mode="after")
    def reject_explicit_nulls(self):
        if any(getattr(self, field) is None for field in self.model_fields_set):
            raise ValueError("Publication fields cannot be null")
        return self


class PublicationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    description: str
    category: Category
    keywords: list[str]
    publisher_username: str
    content_kind: str
    signed: Literal[False] = False
    published_at: UTCDateTime | None


class PublicationDetails(PublicationSummary):
    item_id: UUID
    status: Literal["draft", "published", "unpublished"]
    version: int
    updated_at: UTCDateTime


class AccessRequestCreate(StrictModel):
    purpose: str = Field(min_length=1, max_length=500, pattern=r"^[^\x00]*$")


class AccessRequestSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    publication_id: UUID
    publication_version: int
    title: str
    counterpart_username: str
    purpose: str
    status: Literal["pending", "rejected", "closed", "awaiting_key", "active", "revoked", "expired"]
    requested_at: UTCDateTime
    responded_at: UTCDateTime | None
    grant_id: UUID | None = None
    expires_at: UTCDateTime | None = None


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None


class PasswordConfirmation(StrictModel):
    password: Annotated[str, StringConstraints(strip_whitespace=False, min_length=1, max_length=128)]


class KeyCreate(PasswordConfirmation):
    purpose: Literal["encryption", "signing"] = "encryption"


class KeySummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    purpose: Literal["encryption", "signing"]
    algorithm: str
    key_size: int
    fingerprint: str
    public_key_pem: str
    status: Literal["active", "retired", "revoked", "expired"]
    expires_at: UTCDateTime
    created_at: UTCDateTime


class KeyPackage(StrictModel):
    version: Literal[1]
    grant_id: UUID
    publication_id: UUID
    publication_version: int = Field(gt=0, le=2147483647, strict=True)
    recipient_key_id: UUID
    algorithm: Literal["RSA-OAEP-SHA256"]
    encrypted_key: str = Field(min_length=344, max_length=344)

    @model_validator(mode="after")
    def validate_ciphertext(self):
        decoded = b64decode(self.encrypted_key, validate=True)
        if len(decoded) != 256 or b64encode(decoded).decode("ascii") != self.encrypted_key:
            raise ValueError("Invalid key package")
        return self


class SharedFile(BaseModel):
    id: UUID
    publication_id: UUID
    title: str
    content_type: str
    signed: Literal[False] = False
    status: Literal["active"] = "active"
    expires_at: UTCDateTime
