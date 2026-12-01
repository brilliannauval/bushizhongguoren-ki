"""Add publication and access request tables."""

import sqlalchemy as sa
from alembic import op

revision = "0005_sharing_baseline"
down_revision = "0004_object_cleanup"
branch_labels = None
depends_on = None


def upgrade():
    # The initial migration already creates current tables on a fresh install.
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("publications"):
        op.create_table(
            "publications",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("item_id", sa.String(36), sa.ForeignKey("items.id", ondelete="CASCADE"), nullable=False, unique=True),
            sa.Column("owner_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("title", sa.String(160), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("category", sa.String(20), nullable=False),
            sa.Column("keywords", sa.JSON(), nullable=False),
            sa.Column("content_kind", sa.String(16), nullable=False),
            sa.Column("status", sa.String(16), nullable=False),
            sa.Column("version", sa.Integer(), nullable=False),
            sa.Column("published_at", sa.DateTime(timezone=True)),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_publications_catalog", "publications", ["status", "published_at", "id"])
        op.create_index("ix_publications_owner", "publications", ["owner_id", "updated_at", "id"])

    if not inspector.has_table("access_requests"):
        op.create_table(
            "access_requests",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("publication_id", sa.String(36), sa.ForeignKey("publications.id", ondelete="CASCADE"), nullable=False),
            sa.Column("publication_version", sa.Integer(), nullable=False),
            sa.Column("requester_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("purpose", sa.String(500), nullable=False),
            sa.Column("status", sa.String(16), nullable=False),
            sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("responded_at", sa.DateTime(timezone=True)),
            sa.Column("closed_at", sa.DateTime(timezone=True)),
        )
        op.create_index("ix_access_requests_publication_id", "access_requests", ["publication_id"])
        op.create_index("ix_access_requests_requester", "access_requests", ["requester_id", "requested_at", "id"])
        open_request = sa.text("status IN ('pending', 'approved')")
        op.create_index(
            "uq_access_requests_open", "access_requests",
            ["publication_id", "publication_version", "requester_id"],
            unique=True, postgresql_where=open_request, sqlite_where=open_request,
        )


def downgrade():
    op.drop_table("access_requests")
    op.drop_table("publications")
