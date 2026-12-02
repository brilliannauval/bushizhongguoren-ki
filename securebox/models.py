from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    items: Mapped[list["Item"]] = relationship(back_populates="owner", cascade="all, delete-orphan")


class SessionRecord(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_digest: Mapped[bytes] = mapped_column(LargeBinary(32), unique=True)
    csrf_digest: Mapped[bytes] = mapped_column(LargeBinary(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    __table_args__ = (Index("ix_sessions_last_seen", "last_seen_at"),)


class Item(Base):
    __tablename__ = "items"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    original_size: Mapped[int] = mapped_column(BigInteger)
    metadata_envelope: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)
    owner: Mapped[User] = relationship(back_populates="items")
    variants: Mapped[list["CipherVariant"]] = relationship(back_populates="item", cascade="all, delete-orphan")
    job: Mapped["Job | None"] = relationship(back_populates="item", cascade="all, delete-orphan", uselist=False)
    __table_args__ = (
        CheckConstraint("kind IN ('file', 'profile')", name="ck_items_kind"),
        CheckConstraint("status IN ('queued', 'processing', 'complete', 'failed', 'deleted')", name="ck_items_status"),
        Index("ix_items_owner_created", "owner_id", "created_at"),
        Index("ix_items_owner_status", "owner_id", "status"),
        Index("ix_items_owner_kind_status_created", "owner_id", "kind", "status", "created_at"),
    )


class Job(Base):
    __tablename__ = "jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    item_id: Mapped[str] = mapped_column(ForeignKey("items.id", ondelete="CASCADE"), unique=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    state: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    staging_object_key: Mapped[str] = mapped_column(String(80))
    staging_wrapped_dek: Mapped[bytes] = mapped_column(LargeBinary)
    idempotency_key: Mapped[str] = mapped_column(String(36), unique=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)
    item: Mapped[Item] = relationship(back_populates="job")
    __table_args__ = (
        CheckConstraint("state IN ('queued', 'processing', 'complete', 'failed', 'deleted')", name="ck_jobs_state"),
        Index("ix_jobs_state_created", "state", "created_at"),
    )


class UserWorkSlot(Base):
    __tablename__ = "user_work_slots"
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    work_id: Mapped[str] = mapped_column(String(36), unique=True)
    work_type: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class CipherVariant(Base):
    __tablename__ = "cipher_variants"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    item_id: Mapped[str] = mapped_column(ForeignKey("items.id", ondelete="CASCADE"), index=True)
    algorithm: Mapped[str] = mapped_column(String(8))
    mode: Mapped[str] = mapped_column(String(32))
    backend: Mapped[str] = mapped_column(String(32))
    crypto_version: Mapped[str] = mapped_column(String(32))
    object_key: Mapped[str] = mapped_column(String(80), unique=True)
    wrapped_dek: Mapped[bytes] = mapped_column(LargeBinary)
    byte_count: Mapped[int] = mapped_column(BigInteger)
    digest_sha256: Mapped[str] = mapped_column(String(64))
    encrypt_ms: Mapped[float] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    item: Mapped[Item] = relationship(back_populates="variants")
    __table_args__ = (
        UniqueConstraint("item_id", "algorithm", name="uq_variant_item_algorithm"),
        CheckConstraint("algorithm IN ('aes', 'des', 'rc4')", name="ck_variant_algorithm"),
    )


class BenchmarkRun(Base):
    __tablename__ = "benchmark_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    item_id: Mapped[str] = mapped_column(ForeignKey("items.id", ondelete="CASCADE"), index=True)
    state: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    warmups: Mapped[int] = mapped_column(Integer, default=1)
    sample_count: Mapped[int] = mapped_column(Integer, default=5)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    result_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)
    __table_args__ = (Index("ix_benchmark_owner_item_created", "owner_id", "item_id", "created_at"),)


class RateCounter(Base):
    __tablename__ = "rate_counters"
    subject_digest: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)
    action: Mapped[str] = mapped_column(String(32), primary_key=True)
    window_start: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
    __table_args__ = (Index("ix_rate_counters_window", "window_start"),)


class ObjectCleanup(Base):
    """Durable, idempotent cleanup work for opaque encrypted object keys."""

    __tablename__ = "object_cleanup"
    object_key: Mapped[str] = mapped_column(String(80), primary_key=True)
    # Intentionally not a foreign key: cleanup must survive account/item cascades.
    owner_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class Publication(Base):
    __tablename__ = "publications"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    item_id: Mapped[str] = mapped_column(ForeignKey("items.id", ondelete="CASCADE"), unique=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(20))
    keywords: Mapped[list[str]] = mapped_column(JSON, default=list)
    content_kind: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    version: Mapped[int] = mapped_column(Integer, default=1)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)
    __table_args__ = (
        Index("ix_publications_catalog", "status", "published_at", "id"),
        Index("ix_publications_owner", "owner_id", "updated_at", "id"),
    )


class UserKey(Base):
    __tablename__ = "user_keys"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    purpose: Mapped[str] = mapped_column(String(16))
    algorithm: Mapped[str] = mapped_column(String(32))
    key_size: Mapped[int] = mapped_column(Integer)
    public_key_pem: Mapped[str] = mapped_column(Text)
    certificate_der: Mapped[bytes | None] = mapped_column(LargeBinary)
    fingerprint: Mapped[str] = mapped_column(String(64))
    vault_key_ref: Mapped[str] = mapped_column(String(255))
    private_key_envelope: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    private_key_wrapped_dek: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    private_key_kek_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        UniqueConstraint("id", "owner_id", name="uq_user_keys_id_owner"),
        UniqueConstraint("purpose", "fingerprint", name="uq_user_keys_purpose_fingerprint"),
        CheckConstraint("purpose IN ('encryption', 'signing')", name="ck_user_keys_purpose"),
        CheckConstraint("status IN ('active', 'retired', 'revoked')", name="ck_user_keys_status"),
        CheckConstraint("key_size > 0", name="ck_user_keys_size"),
        CheckConstraint("purpose != 'signing' OR certificate_der IS NOT NULL", name="ck_user_keys_signing_certificate"),
        Index("ix_user_keys_owner", "owner_id"),
        Index(
            "uq_user_keys_active", "owner_id", "purpose", unique=True,
            postgresql_where=text("status = 'active'"), sqlite_where=text("status = 'active'"),
        ),
    )


class AccessRequest(Base):
    __tablename__ = "access_requests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    publication_id: Mapped[str] = mapped_column(ForeignKey("publications.id", ondelete="CASCADE"), index=True)
    publication_version: Mapped[int] = mapped_column(Integer)
    requester_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    recipient_key_id: Mapped[str | None] = mapped_column(String(36))
    purpose: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    responded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        ForeignKeyConstraint(
            ["recipient_key_id", "requester_id"], ["user_keys.id", "user_keys.owner_id"],
            name="fk_access_requests_recipient_key",
        ),
        UniqueConstraint("id", "recipient_key_id", "publication_version", name="uq_access_requests_grant_target"),
        CheckConstraint(
            "recipient_key_id IS NOT NULL OR status IN ('closed', 'rejected')",
            name="ck_access_requests_open_has_key",
        ),
        Index("ix_access_requests_recipient_key", "recipient_key_id"),
        Index("ix_access_requests_requester", "requester_id", "requested_at", "id"),
        Index(
            "uq_access_requests_open", "publication_id", "publication_version", "requester_id",
            unique=True,
            postgresql_where=text("status IN ('pending', 'approved')"),
            sqlite_where=text("status IN ('pending', 'approved')"),
        ),
    )


class AccessGrant(Base):
    __tablename__ = "access_grants"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    request_id: Mapped[str] = mapped_column(String(36))
    recipient_key_id: Mapped[str] = mapped_column(String(36))
    publication_version: Mapped[int] = mapped_column(Integer)
    approval_key: Mapped[str | None] = mapped_column(String(36))
    status: Mapped[str] = mapped_column(String(16), default="awaiting_key")
    object_key: Mapped[str | None] = mapped_column(String(80))
    content_size_bytes: Mapped[int] = mapped_column(BigInteger)
    vault_sharing_key_ref: Mapped[str | None] = mapped_column(String(255))
    package_encrypted_key: Mapped[bytes | None] = mapped_column(LargeBinary)
    sharing_key_envelope: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    sharing_key_wrapped_dek: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    sharing_key_kek_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id", "recipient_key_id", "publication_version"],
            ["access_requests.id", "access_requests.recipient_key_id", "access_requests.publication_version"],
            name="fk_access_grants_request_target", ondelete="CASCADE",
        ),
        UniqueConstraint("request_id", name="uq_access_grants_request"),
        UniqueConstraint("object_key", name="uq_access_grants_object_key"),
        CheckConstraint("status IN ('preparing', 'awaiting_key', 'active', 'revoked', 'expired')", name="ck_access_grants_status"),
        CheckConstraint("content_size_bytes >= 0", name="ck_access_grants_size"),
        CheckConstraint(
            "status IN ('preparing', 'revoked', 'expired') OR "
            "(object_key IS NOT NULL AND vault_sharing_key_ref IS NOT NULL AND package_encrypted_key IS NOT NULL)",
            name="ck_access_grants_live_payload",
        ),
        Index("ix_access_grants_expiry", "status", "expires_at", "id"),
        Index("ix_access_grants_recipient_key", "recipient_key_id", "status"),
    )


class SignedArtifact(Base):
    __tablename__ = "signed_artifacts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    item_id: Mapped[str] = mapped_column(ForeignKey("items.id", ondelete="CASCADE"), index=True)
    signing_key_id: Mapped[str] = mapped_column(String(36))
    object_key: Mapped[str] = mapped_column(String(80), unique=True)
    wrapped_dek: Mapped[bytes] = mapped_column(LargeBinary)
    kek_version: Mapped[str] = mapped_column(String(32))
    content_size_bytes: Mapped[int] = mapped_column(BigInteger)
    content_sha256: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    __table_args__ = (
        ForeignKeyConstraint(
            ["signing_key_id", "owner_id"], ["user_keys.id", "user_keys.owner_id"],
            name="fk_signed_artifacts_signing_key_owner", ondelete="CASCADE",
        ),
        CheckConstraint("content_size_bytes > 0", name="ck_signed_artifacts_size"),
        Index("ix_signed_artifacts_owner_item_created", "owner_id", "item_id", "created_at"),
    )
