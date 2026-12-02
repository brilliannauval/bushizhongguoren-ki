import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path


def test_fresh_database_upgrade_handles_current_metadata_columns(tmp_path):
    database = tmp_path / "fresh.sqlite"
    env = {**os.environ, "APP_ENV": "development", "DATABASE_URL": f"sqlite:///{database.as_posix()}"}
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=root, env=env, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr

    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT version_num FROM alembic_version").fetchall() == [
            ("0010_signed_artifacts",)
        ]
        assert "private_key_envelope" in {
            column[1] for column in db.execute("PRAGMA table_info(user_keys)")
        }
        assert "sharing_key_envelope" in {
            column[1] for column in db.execute("PRAGMA table_info(access_grants)")
        }
        assert "content_sha256" in {
            column[1] for column in db.execute("PRAGMA table_info(signed_artifacts)")
        }


def test_upgrade_from_frontend_lease_revision_preserves_existing_rows(tmp_path):
    database = tmp_path / "frontend.sqlite"
    env = {**os.environ, "APP_ENV": "development", "DATABASE_URL": f"sqlite:///{database.as_posix()}"}
    root = Path(__file__).resolve().parents[1]

    def upgrade(revision):
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", revision],
            cwd=root, env=env, capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 0, result.stderr

    upgrade("0005_job_lease_tokens")
    with closing(sqlite3.connect(database)) as db, db:
        # Revision 0001 uses the current ORM metadata, so remove tables that the
        # frontend checkout did not have when it ran its initial migration.
        for table in ("signed_artifacts", "access_grants", "access_requests", "publications", "user_keys"):
            db.execute("DROP TABLE " + table)
        db.execute(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)",
            ("legacy-user", "legacy", "fixture"),
        )
        db.execute(
            "INSERT INTO items (id, owner_id, kind, status, original_size, metadata_envelope, created_at, updated_at) "
            "VALUES (?, ?, 'file', 'complete', 3, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
            ("legacy-item", "legacy-user", b"existing metadata"),
        )

    upgrade("head")
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT version_num FROM alembic_version").fetchall() == [("0010_signed_artifacts",)]
        assert db.execute("SELECT metadata_envelope FROM items WHERE id = ?", ("legacy-item",)).fetchone() == (
            b"existing metadata",
        )
        assert "approval_key" in {column[1] for column in db.execute("PRAGMA table_info(access_grants)")}
        assert "private_key_envelope" in {column[1] for column in db.execute("PRAGMA table_info(user_keys)")}
        assert "sharing_key_envelope" in {column[1] for column in db.execute("PRAGMA table_info(access_grants)")}
        assert "content_sha256" in {column[1] for column in db.execute("PRAGMA table_info(signed_artifacts)")}
