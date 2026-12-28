"""Database lifecycle, migration, transaction, and backup-path tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from ciphernest.core.errors import (
    DatabaseBusyError,
    DatabaseCorruptionError,
    DatabaseError,
    DatabaseVersionError,
    ValidationError,
)
from ciphernest.database import database as database_module
from ciphernest.database.database import Database, _translate_sqlite_error
from ciphernest.database.migrations import LATEST_SCHEMA_VERSION, Migration


class FailingConnection:
    """Delegate to a real connection, raising a chosen error for one SQL statement."""

    def __init__(self, real: sqlite3.Connection, *, fail_on: str, error: Exception) -> None:
        self._real = real
        self._fail_on = fail_on
        self._error = error
        self.failures = 0

    def execute(self, sql: str, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        if sql.strip().upper().startswith(self._fail_on):
            self.failures += 1
            raise self._error
        return self._real.execute(sql, *args, **kwargs)

    def backup(self, target: sqlite3.Connection) -> None:
        raise self._error


class TestDatabaseOpenAndMigrations:
    def test_open_configures_pragmas_migrates_and_closes_cleanly(self, tmp_path: Path) -> None:
        path = tmp_path / "nested" / "vault.sqlite3"
        db = Database(path)
        assert db.is_open is False
        with pytest.raises(DatabaseError, match="not open"):
            _ = db.connection
        assert db.open() is db
        assert db.open() is db  # opening an already-open database is idempotent
        assert db.is_open is True
        assert db.schema_version() == LATEST_SCHEMA_VERSION
        with db.reader() as conn:
            assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
            assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
            assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
            assert conn.execute("PRAGMA user_version").fetchone()[0] == LATEST_SCHEMA_VERSION
            assert conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0] == 1
            assert conn.row_factory is sqlite3.Row
        db.close()
        db.close()  # closing twice is safe
        assert db.is_open is False
        with pytest.raises(DatabaseError):
            db.schema_version()

    def test_context_manager_opens_and_closes(self, tmp_path: Path) -> None:
        db = Database(tmp_path / "vault.sqlite3")
        with db as entered:
            assert entered is db
            assert db.is_open is True
        assert db.is_open is False

    def test_quick_integrity_check_rejects_bad_results(self) -> None:
        db = Database(Path("unused.sqlite3"))

        class Passing:
            def execute(self, _sql: str) -> Any:
                return self

            def fetchall(self) -> list[tuple[str]]:
                return [("ok",)]

        class Failing:
            def execute(self, _sql: str) -> Any:
                raise sqlite3.DatabaseError("malformed")

        class BadRows:
            def execute(self, _sql: str) -> Any:
                return self

            def fetchall(self) -> list[tuple[str]]:
                return [("corrupt",)]

        db._quick_integrity_check(Passing())  # type: ignore[arg-type]
        with pytest.raises(DatabaseCorruptionError):
            db._quick_integrity_check(Failing())  # type: ignore[arg-type]
        with pytest.raises(DatabaseCorruptionError):
            db._quick_integrity_check(BadRows())  # type: ignore[arg-type]

    def test_apply_migrations_is_idempotent_and_rolls_back_failed_migration(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        conn = sqlite3.connect(":memory:", isolation_level=None)
        try:
            db = Database(Path("unused.sqlite3"))
            db._apply_migrations(conn)
            assert conn.execute("PRAGMA user_version").fetchone()[0] == LATEST_SCHEMA_VERSION
            db._apply_migrations(conn)  # nothing pending
            assert conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0] == 1

            broken = (
                Migration(1, "broken", ("CREATE TABLE temporary_table (x INTEGER)", "BAD SQL")),
            )
            monkeypatch.setattr(database_module, "MIGRATIONS", broken)
            monkeypatch.setattr(database_module, "LATEST_SCHEMA_VERSION", 1)
            conn2 = sqlite3.connect(":memory:", isolation_level=None)
            try:
                with pytest.raises(DatabaseError):
                    db._apply_migrations(conn2)
                assert conn2.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0] == 0
                assert (
                    conn2.execute(
                        "SELECT COUNT(*) FROM sqlite_master WHERE name = 'temporary_table'"
                    ).fetchone()[0]
                    == 0
                )
            finally:
                conn2.close()
        finally:
            conn.close()

    def test_inconsistent_migration_history_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db = Database(Path("unused.sqlite3"))
        conn = sqlite3.connect(":memory:", isolation_level=None)
        try:
            conn.execute(
                "CREATE TABLE schema_migrations "
                "(version INTEGER PRIMARY KEY, name TEXT, applied_at TEXT)"
            )
            conn.execute("INSERT INTO schema_migrations VALUES (2, 'future', 'now')")
            monkeypatch.setattr(
                database_module,
                "MIGRATIONS",
                (Migration(1, "first", ("CREATE TABLE first_table (x INTEGER)",)),),
            )
            monkeypatch.setattr(database_module, "LATEST_SCHEMA_VERSION", 2)
            with pytest.raises(DatabaseError, match="migration history is inconsistent"):
                db._apply_migrations(conn)
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        finally:
            conn.close()

    def test_newer_schema_version_is_rejected_and_connection_is_released(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "vault.sqlite3"
        with Database(path):
            pass
        raw = sqlite3.connect(path)
        try:
            raw.execute("INSERT INTO schema_migrations VALUES (999, 'future', 'now')")
            raw.commit()
        finally:
            raw.close()

        db = Database(path)
        with pytest.raises(DatabaseVersionError):
            db.open()
        assert db.is_open is False

    def test_invalid_database_files_raise_safe_errors(self, tmp_path: Path) -> None:
        blocker = tmp_path / "blocker"
        blocker.write_text("file", encoding="utf-8")
        with pytest.raises(OSError):
            # Parent creation happens before sqlite3.connect; a non-directory parent is an OSError.
            Database(blocker / "vault.sqlite3").open()
        garbage = tmp_path / "garbage.sqlite3"
        garbage.write_bytes(b"this is not a sqlite database" * 100)
        db = Database(garbage)
        with pytest.raises(DatabaseError):
            db.open()
        assert db.is_open is False
        corrupt_dir = tmp_path / "dbdir"
        corrupt_dir.mkdir()
        with pytest.raises(DatabaseError):
            Database(corrupt_dir).open()


class TestDatabaseQueriesAndTransactions:
    @pytest.fixture
    def db(self, tmp_path: Path) -> Any:
        database = Database(tmp_path / "vault.sqlite3")
        database.open()
        with database.transaction() as conn:
            conn.execute("CREATE TABLE probe (value TEXT NOT NULL)")
        yield database
        database.close()

    def test_reader_wraps_sqlite_errors_and_passes_domain_errors(self, db: Database) -> None:
        with db.reader() as conn:
            assert conn.execute("SELECT 1").fetchone()[0] == 1
        with pytest.raises(DatabaseError), db.reader() as conn:
            conn.execute("SELECT * FROM table_that_does_not_exist")
        with pytest.raises(ValidationError), db.reader():
            raise ValidationError("domain error")

    def test_transaction_commit_and_all_rollback_paths(self, db: Database) -> None:
        with db.transaction() as conn:
            conn.execute("INSERT INTO probe VALUES ('committed')")
        assert [row[0] for row in self._values(db)] == ["committed"]

        with pytest.raises(ValidationError), db.transaction() as conn:
            conn.execute("INSERT INTO probe VALUES ('domain-rollback')")
            raise ValidationError("stop")
        assert [row[0] for row in self._values(db)] == ["committed"]

        with pytest.raises(RuntimeError), db.transaction() as conn:
            conn.execute("INSERT INTO probe VALUES ('generic-rollback')")
            raise RuntimeError("stop")
        assert [row[0] for row in self._values(db)] == ["committed"]

        with pytest.raises(DatabaseError), db.transaction() as conn:
            conn.execute("INSERT INTO probe VALUES ('sqlite-rollback')")
            conn.execute("INSERT INTO missing_table VALUES (1)")
        assert [row[0] for row in self._values(db)] == ["committed"]

        with db.transaction() as conn:
            conn.execute("INSERT INTO probe VALUES ('outer')")
            with pytest.raises(DatabaseError, match="Nested"), db.transaction():
                pass
            conn.execute("INSERT INTO probe VALUES ('outer-2')")
        assert [row[0] for row in self._values(db)] == ["committed", "outer", "outer-2"]

    def test_begin_and_commit_failures_translate_and_reset_state(self, db: Database) -> None:
        real = db.connection
        busy = FailingConnection(real, fail_on="BEGIN", error=sqlite3.OperationalError("locked"))
        db._conn = busy  # type: ignore[assignment]
        with pytest.raises(DatabaseBusyError), db.transaction():
            pass
        assert db._in_transaction is False
        assert busy.failures == 1

        commit_failure = FailingConnection(
            real, fail_on="COMMIT", error=sqlite3.OperationalError("disk I/O error")
        )
        db._conn = commit_failure  # type: ignore[assignment]
        with pytest.raises(DatabaseError), db.transaction() as conn:
            conn.execute("INSERT INTO probe VALUES ('not-committed')")
        assert db._in_transaction is False
        assert [row[0] for row in self._values(db)] == []

        # Restore the real connection before fixture teardown.
        db._conn = real

    @staticmethod
    def _values(db: Database) -> list[tuple[str]]:
        with db.reader() as conn:
            return [tuple(row) for row in conn.execute("SELECT value FROM probe ORDER BY rowid")]

    def test_checkpoint_validation_and_closed_database(self, tmp_path: Path) -> None:
        db = Database(tmp_path / "vault.sqlite3")
        db.checkpoint()  # closed is a no-op
        with pytest.raises(ValueError, match="Unsupported checkpoint"):
            db.checkpoint("BOGUS")
        db.open()
        try:
            for mode in ("PASSIVE", "FULL", "RESTART", "TRUNCATE"):
                db.checkpoint(mode)
            assert db.integrity_check() is True
        finally:
            db.close()
        assert db.integrity_check() is False
        db.checkpoint()

    def test_integrity_check_returns_false_on_sqlite_error(self, db: Database) -> None:
        real = db.connection

        class Broken:
            def execute(self, _sql: str) -> Any:
                raise sqlite3.DatabaseError("broken")

        db._conn = Broken()  # type: ignore[assignment]
        try:
            assert db.integrity_check() is False
        finally:
            db._conn = real

    def test_backup_to_writes_snapshot_and_cleans_up_on_failure(
        self, db: Database, tmp_path: Path
    ) -> None:
        with db.transaction() as conn:
            conn.execute("INSERT INTO probe VALUES ('backup-row')")
        destination = tmp_path / "snapshots" / "snapshot.sqlite3"
        destination.parent.mkdir()
        destination.write_bytes(b"stale snapshot")
        db.backup_to(destination)
        assert destination.is_file()
        snapshot = sqlite3.connect(destination)
        try:
            assert snapshot.execute("SELECT value FROM probe").fetchall() == [("backup-row",)]
            assert snapshot.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"
        finally:
            snapshot.close()

        real = db.connection
        failing = FailingConnection(
            real, fail_on="NEVER", error=sqlite3.OperationalError("disk full")
        )
        db._conn = failing  # type: ignore[assignment]
        try:
            with pytest.raises(DatabaseError):
                db.backup_to(destination)
            assert not destination.exists()
        finally:
            db._conn = real

    def test_sqlite_error_translation(self) -> None:
        assert isinstance(
            _translate_sqlite_error(sqlite3.OperationalError("locked")), DatabaseBusyError
        )
        assert isinstance(
            _translate_sqlite_error(sqlite3.OperationalError("busy")), DatabaseBusyError
        )
        integrity = _translate_sqlite_error(sqlite3.IntegrityError("UNIQUE failed"))
        assert isinstance(integrity, DatabaseError)
        assert "inconsistent" in integrity.user_message
        assert isinstance(_translate_sqlite_error(sqlite3.OperationalError("nope")), DatabaseError)
