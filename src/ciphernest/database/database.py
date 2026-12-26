"""SQLite connection management, PRAGMAs, transactions, integrity checks, migrations."""

from __future__ import annotations

import contextlib
import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path

from ciphernest.core.errors import (
    CipherNestError,
    DatabaseBusyError,
    DatabaseCorruptionError,
    DatabaseError,
    DatabaseVersionError,
)
from ciphernest.database.migrations import LATEST_SCHEMA_VERSION, MIGRATIONS
from ciphernest.platform.permissions import ensure_private_dir, ensure_private_file, restrict_file
from ciphernest.utils.timeutil import now_iso


def _translate_sqlite_error(exc: sqlite3.Error) -> CipherNestError:
    text = str(exc).lower()
    if "locked" in text or "busy" in text:
        return DatabaseBusyError()
    if isinstance(exc, sqlite3.IntegrityError):
        return DatabaseError("The vault database rejected an inconsistent change.")
    return DatabaseError()


class Database:
    """Thread-safe wrapper around one SQLite connection.

    The connection is shared between UI and short worker operations under an RLock.
    Multi-statement changes must be wrapped in ``with db.transaction():``.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._in_transaction = False

    # ------------------------------------------------------------------ lifecycle
    def open(self) -> Database:
        """Open the database, validate integrity, configure PRAGMAs, and migrate."""
        with self._lock:
            if self._conn is not None:
                return self
            ensure_private_dir(self.path.parent)
            try:
                conn = sqlite3.connect(
                    str(self.path),
                    timeout=5.0,
                    isolation_level=None,
                    check_same_thread=False,
                )
            except sqlite3.Error as exc:
                raise _translate_sqlite_error(exc) from exc
            conn.row_factory = sqlite3.Row
            self._conn = conn
            try:
                self._configure(conn)
                self._quick_integrity_check(conn)
                self._apply_migrations(conn)
                restrict_file(self.path)
                for suffix in ("-wal", "-shm"):
                    sidecar = Path(str(self.path) + suffix)
                    if sidecar.exists():
                        restrict_file(sidecar)
            except CipherNestError:
                with contextlib.suppress(sqlite3.Error):
                    conn.close()
                self._conn = None
                raise
            except sqlite3.Error as exc:
                with contextlib.suppress(sqlite3.Error):
                    conn.close()
                self._conn = None
                raise _translate_sqlite_error(exc) from exc
            return self

    def _configure(self, conn: sqlite3.Connection) -> None:
        pragmas = (
            "PRAGMA foreign_keys = ON",
            "PRAGMA journal_mode = WAL",
            "PRAGMA synchronous = FULL",
            "PRAGMA secure_delete = ON",
            "PRAGMA temp_store = MEMORY",
            "PRAGMA busy_timeout = 5000",
        )
        for pragma in pragmas:
            conn.execute(pragma)
        with contextlib.suppress(sqlite3.Error):
            conn.execute("PRAGMA trusted_schema = OFF")

    def _quick_integrity_check(self, conn: sqlite3.Connection) -> None:
        try:
            rows = conn.execute("PRAGMA integrity_check").fetchall()
        except sqlite3.Error as exc:
            raise DatabaseCorruptionError() from exc
        if len(rows) != 1 or rows[0][0] != "ok":
            raise DatabaseCorruptionError()

    def _apply_migrations(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version    INTEGER PRIMARY KEY,
                name       TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )
        applied_rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
        applied = {int(row[0]) for row in applied_rows}
        if applied and max(applied) > LATEST_SCHEMA_VERSION:
            raise DatabaseVersionError()
        pending = [m for m in MIGRATIONS if m.version not in applied]
        if not pending:
            return
        conn.execute("BEGIN IMMEDIATE")
        try:
            for migration in pending:
                if migration.version <= max(applied, default=0):
                    raise DatabaseError("Database migration history is inconsistent.")
                for statement in migration.statements:
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (migration.version, migration.name, now_iso()),
                )
                conn.execute(f"PRAGMA user_version = {int(migration.version)}")
            conn.execute("COMMIT")
        except CipherNestError:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
            raise
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
            raise _translate_sqlite_error(exc) from exc

    def close(self) -> None:
        """Checkpoint the WAL (best effort), close the connection, and release it."""
        with self._lock:
            if self._conn is None:
                return
            with contextlib.suppress(sqlite3.Error):
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with contextlib.suppress(sqlite3.Error):
                self._conn.close()
            self._conn = None
            self._in_transaction = False

    # ------------------------------------------------------------------ access
    @property
    def is_open(self) -> bool:
        return self._conn is not None

    @property
    def connection(self) -> sqlite3.Connection:
        with self._lock:
            if self._conn is None:
                raise DatabaseError("The vault database is not open.")
            return self._conn

    @contextlib.contextmanager
    def reader(self) -> Iterator[sqlite3.Connection]:
        """Hold the connection lock for one or more statements (no transaction control)."""
        with self._lock:
            conn = self.connection
            try:
                yield conn
            except CipherNestError:
                raise
            except sqlite3.Error as exc:
                raise _translate_sqlite_error(exc) from exc

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run statements in one IMMEDIATE transaction (nested calls are rejected)."""
        with self._lock:
            conn = self.connection
            if self._in_transaction:
                raise DatabaseError("Nested database transactions are not supported.")
            self._in_transaction = True
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                except sqlite3.Error as exc:
                    raise _translate_sqlite_error(exc) from exc
                try:
                    yield conn
                except CipherNestError:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise
                except sqlite3.Error as exc:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise _translate_sqlite_error(exc) from exc
                except Exception:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise
                else:
                    try:
                        conn.execute("COMMIT")
                    except sqlite3.Error as exc:
                        with contextlib.suppress(sqlite3.Error):
                            conn.execute("ROLLBACK")
                        raise _translate_sqlite_error(exc) from exc
            finally:
                self._in_transaction = False

    # ------------------------------------------------------------------ maintenance
    def checkpoint(self, mode: str = "TRUNCATE") -> None:
        """Best-effort WAL checkpoint; only TRUNCATE/PASSIVE/FULL/RESTART are accepted."""
        if mode not in {"TRUNCATE", "PASSIVE", "FULL", "RESTART"}:
            raise ValueError("Unsupported checkpoint mode.")
        with self._lock:
            if self._conn is None:
                return
            with contextlib.suppress(sqlite3.Error):
                self._conn.execute(f"PRAGMA wal_checkpoint({mode})")

    def integrity_check(self) -> bool:
        """Return True only when SQLite reports a clean integrity check."""
        with self._lock:
            if self._conn is None:
                return False
            try:
                rows = self._conn.execute("PRAGMA integrity_check").fetchall()
            except sqlite3.Error:
                return False
            return len(rows) == 1 and rows[0][0] == "ok"

    def backup_to(self, destination: Path) -> None:
        """Write a consistent snapshot using SQLite's online backup API."""
        destination = Path(destination)
        ensure_private_dir(destination.parent)
        if destination.exists():
            destination.unlink()
        with self._lock:
            source = self.connection
            try:
                target = sqlite3.connect(str(destination))
                try:
                    source.backup(target)
                    target.execute("PRAGMA journal_mode = DELETE")
                    target.commit()
                finally:
                    target.close()
            except sqlite3.Error as exc:
                with contextlib.suppress(OSError):
                    destination.unlink()
                raise _translate_sqlite_error(exc) from exc
        ensure_private_file(destination)
        restrict_file(destination)

    def schema_version(self) -> int:
        with self.reader() as conn:
            row = conn.execute("PRAGMA user_version").fetchone()
            return int(row[0]) if row else 0

    def __enter__(self) -> Database:
        return self.open()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
