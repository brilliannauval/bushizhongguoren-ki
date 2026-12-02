"""Store locally wrapped private and grant keys for the crypto adapter."""

import sqlalchemy as sa
from alembic import op

revision = "0009_local_vault_key_material"
down_revision = "0008_merge_local_histories"
branch_labels = None
depends_on = None


def _column_names(table_name):
    return {column["name"] for column in sa.inspect(op.get_bind()).get_columns(table_name)}


def _add_missing_columns(table_name, columns):
    existing = _column_names(table_name)
    missing = [column for column in columns if column.name not in existing]
    if missing:
        with op.batch_alter_table(table_name) as batch:
            for column in missing:
                batch.add_column(column)


def _drop_existing_columns(table_name, column_names):
    existing = _column_names(table_name)
    present = [name for name in column_names if name in existing]
    if present:
        with op.batch_alter_table(table_name) as batch:
            for name in present:
                batch.drop_column(name)


def upgrade():
    _add_missing_columns(
        "user_keys",
        [
            sa.Column("private_key_envelope", sa.LargeBinary(), nullable=True),
            sa.Column("private_key_wrapped_dek", sa.LargeBinary(), nullable=True),
            sa.Column("private_key_kek_version", sa.String(length=32), nullable=True),
        ],
    )
    _add_missing_columns(
        "access_grants",
        [
            sa.Column("sharing_key_envelope", sa.LargeBinary(), nullable=True),
            sa.Column("sharing_key_wrapped_dek", sa.LargeBinary(), nullable=True),
            sa.Column("sharing_key_kek_version", sa.String(length=32), nullable=True),
        ],
    )


def downgrade():
    _drop_existing_columns(
        "access_grants",
        ("sharing_key_kek_version", "sharing_key_wrapped_dek", "sharing_key_envelope"),
    )
    _drop_existing_columns(
        "user_keys",
        ("private_key_kek_version", "private_key_wrapped_dek", "private_key_envelope"),
    )
