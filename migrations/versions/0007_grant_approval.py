"""Reserve a grant and its object before calling the vault."""

import sqlalchemy as sa
from alembic import op

revision = "0007_grant_approval"
down_revision = "0006_sharing_grants"
branch_labels = None
depends_on = None

PAYLOAD = "(object_key IS NOT NULL AND vault_sharing_key_ref IS NOT NULL AND package_encrypted_key IS NOT NULL)"


def upgrade():
    schema = sa.inspect(op.get_bind())
    if "approval_key" in {column["name"] for column in schema.get_columns("access_grants")}:
        return
    with op.batch_alter_table("access_grants") as batch:
        batch.add_column(sa.Column("approval_key", sa.String(36)))
        batch.drop_constraint("ck_access_grants_status", type_="check")
        batch.drop_constraint("ck_access_grants_live_payload", type_="check")
        batch.create_check_constraint(
            "ck_access_grants_status", "status IN ('preparing', 'awaiting_key', 'active', 'revoked', 'expired')",
        )
        batch.create_check_constraint(
            "ck_access_grants_live_payload", "status IN ('preparing', 'revoked', 'expired') OR " + PAYLOAD,
        )


def downgrade():
    op.execute(sa.text(
        "INSERT INTO object_cleanup (object_key, owner_id, created_at) "
        "SELECT g.object_key, p.owner_id, CURRENT_TIMESTAMP FROM access_grants g "
        "JOIN access_requests r ON r.id = g.request_id JOIN publications p ON p.id = r.publication_id "
        "WHERE g.status = 'preparing' AND g.object_key IS NOT NULL ON CONFLICT (object_key) DO NOTHING"
    ))
    op.execute(sa.text("DELETE FROM access_grants WHERE status = 'preparing'"))
    with op.batch_alter_table("access_grants") as batch:
        batch.drop_constraint("ck_access_grants_status", type_="check")
        batch.drop_constraint("ck_access_grants_live_payload", type_="check")
        batch.drop_column("approval_key")
        batch.create_check_constraint(
            "ck_access_grants_status", "status IN ('awaiting_key', 'active', 'revoked', 'expired')",
        )
        batch.create_check_constraint("ck_access_grants_live_payload", "status IN ('revoked', 'expired') OR " + PAYLOAD)
