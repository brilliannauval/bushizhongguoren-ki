"""Store public key metadata and bind access grants to a requested key."""

import sqlalchemy as sa
from alembic import op

revision = "0006_sharing_grants"
down_revision = "0005_sharing_baseline"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    # Revision 0001 can already create the current schema on a fresh database.
    if not inspector.has_table("user_keys"):
        op.create_table(
            "user_keys",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("owner_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("purpose", sa.String(16), nullable=False),
            sa.Column("algorithm", sa.String(32), nullable=False),
            sa.Column("key_size", sa.Integer(), nullable=False),
            sa.Column("public_key_pem", sa.Text(), nullable=False),
            sa.Column("certificate_der", sa.LargeBinary()),
            sa.Column("fingerprint", sa.String(64), nullable=False),
            sa.Column("vault_key_ref", sa.String(255), nullable=False),
            sa.Column("status", sa.String(16), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("retired_at", sa.DateTime(timezone=True)),
            sa.Column("revoked_at", sa.DateTime(timezone=True)),
            sa.UniqueConstraint("id", "owner_id", name="uq_user_keys_id_owner"),
            sa.UniqueConstraint("purpose", "fingerprint", name="uq_user_keys_purpose_fingerprint"),
            sa.CheckConstraint("purpose IN ('encryption', 'signing')", name="ck_user_keys_purpose"),
            sa.CheckConstraint("status IN ('active', 'retired', 'revoked')", name="ck_user_keys_status"),
            sa.CheckConstraint("key_size > 0", name="ck_user_keys_size"),
            sa.CheckConstraint(
                "purpose != 'signing' OR certificate_der IS NOT NULL", name="ck_user_keys_signing_certificate",
            ),
        )
        op.create_index("ix_user_keys_owner", "user_keys", ["owner_id"])
        active = sa.text("status = 'active'")
        op.create_index(
            "uq_user_keys_active", "user_keys", ["owner_id", "purpose"],
            unique=True, postgresql_where=active, sqlite_where=active,
        )

    if "recipient_key_id" not in {column["name"] for column in inspector.get_columns("access_requests")}:
        requests = sa.table(
            "access_requests", sa.column("status", sa.String()), sa.column("closed_at", sa.DateTime(timezone=True)),
        )
        # Old requests never selected a key. Keep their history and let users request again.
        bind.execute(requests.update().where(requests.c.status.in_(("pending", "approved"))).values(
            status="closed", closed_at=sa.func.now(),
        ))
        with op.batch_alter_table("access_requests") as batch:
            batch.add_column(sa.Column("recipient_key_id", sa.String(36)))
            batch.create_foreign_key(
                "fk_access_requests_recipient_key", "user_keys",
                ["recipient_key_id", "requester_id"], ["id", "owner_id"],
            )
            batch.create_unique_constraint(
                "uq_access_requests_grant_target", ["id", "recipient_key_id", "publication_version"],
            )
            batch.create_check_constraint(
                "ck_access_requests_open_has_key", "recipient_key_id IS NOT NULL OR status IN ('closed', 'rejected')",
            )
            batch.create_index("ix_access_requests_recipient_key", ["recipient_key_id"])

    if not inspector.has_table("access_grants"):
        op.create_table(
            "access_grants",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("request_id", sa.String(36), nullable=False),
            sa.Column("recipient_key_id", sa.String(36), nullable=False),
            sa.Column("publication_version", sa.Integer(), nullable=False),
            sa.Column("status", sa.String(16), nullable=False),
            sa.Column("object_key", sa.String(80)),
            sa.Column("content_size_bytes", sa.BigInteger(), nullable=False),
            sa.Column("vault_sharing_key_ref", sa.String(255)),
            sa.Column("package_encrypted_key", sa.LargeBinary()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("activated_at", sa.DateTime(timezone=True)),
            sa.Column("revoked_at", sa.DateTime(timezone=True)),
            sa.ForeignKeyConstraint(
                ["request_id", "recipient_key_id", "publication_version"],
                ["access_requests.id", "access_requests.recipient_key_id", "access_requests.publication_version"],
                name="fk_access_grants_request_target", ondelete="CASCADE",
            ),
            sa.UniqueConstraint("request_id", name="uq_access_grants_request"),
            sa.UniqueConstraint("object_key", name="uq_access_grants_object_key"),
            sa.CheckConstraint("status IN ('awaiting_key', 'active', 'revoked', 'expired')", name="ck_access_grants_status"),
            sa.CheckConstraint("content_size_bytes >= 0", name="ck_access_grants_size"),
            sa.CheckConstraint(
                "status IN ('revoked', 'expired') OR "
                "(object_key IS NOT NULL AND vault_sharing_key_ref IS NOT NULL AND package_encrypted_key IS NOT NULL)",
                name="ck_access_grants_live_payload",
            ),
        )
        op.create_index("ix_access_grants_expiry", "access_grants", ["status", "expires_at", "id"])
        op.create_index("ix_access_grants_recipient_key", "access_grants", ["recipient_key_id", "status"])


def downgrade():
    op.drop_table("access_grants")
    with op.batch_alter_table("access_requests") as batch:
        batch.drop_index("ix_access_requests_recipient_key")
        batch.drop_constraint("ck_access_requests_open_has_key", type_="check")
        batch.drop_constraint("uq_access_requests_grant_target", type_="unique")
        batch.drop_constraint("fk_access_requests_recipient_key", type_="foreignkey")
        batch.drop_column("recipient_key_id")
    op.drop_table("user_keys")
