"""Persist encrypted signed PDF copies."""

import sqlalchemy as sa
from alembic import op

revision = "0010_signed_artifacts"
down_revision = "0009_local_vault_key_material"
branch_labels = None
depends_on = None


def upgrade():
    if sa.inspect(op.get_bind()).has_table("signed_artifacts"):
        return
    op.create_table(
        "signed_artifacts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("owner_id", sa.String(length=36), nullable=False),
        sa.Column("item_id", sa.String(length=36), nullable=False),
        sa.Column("signing_key_id", sa.String(length=36), nullable=False),
        sa.Column("object_key", sa.String(length=80), nullable=False),
        sa.Column("wrapped_dek", sa.LargeBinary(), nullable=False),
        sa.Column("kek_version", sa.String(length=32), nullable=False),
        sa.Column("content_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.String(length=200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("content_size_bytes > 0", name="ck_signed_artifacts_size"),
        sa.ForeignKeyConstraint(["item_id"], ["items.id"], name="fk_signed_artifacts_item_id_items", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], name="fk_signed_artifacts_owner_id_users", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["signing_key_id", "owner_id"], ["user_keys.id", "user_keys.owner_id"],
            name="fk_signed_artifacts_signing_key_owner", ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("object_key"),
    )
    op.create_index("ix_signed_artifacts_owner_id", "signed_artifacts", ["owner_id"])
    op.create_index("ix_signed_artifacts_item_id", "signed_artifacts", ["item_id"])
    op.create_index(
        "ix_signed_artifacts_owner_item_created",
        "signed_artifacts",
        ["owner_id", "item_id", "created_at"],
    )


def downgrade():
    if sa.inspect(op.get_bind()).has_table("signed_artifacts"):
        op.drop_table("signed_artifacts")
