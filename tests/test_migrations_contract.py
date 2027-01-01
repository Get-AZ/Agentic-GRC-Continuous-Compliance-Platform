import hashlib
from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path("scripts").resolve()))
import _apply_migrations as runner


class _FakeCursor:
    def __init__(self, applied_rows):
        self._applied_rows = applied_rows
        self.executed = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))

    def fetchall(self):
        return list(self._applied_rows)


class _FakeConn:
    def __init__(self, applied_rows):
        self.cursor_obj = _FakeCursor(applied_rows)
        self.committed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def cursor(self):
        return self.cursor_obj

    def commit(self):
        self.committed = True


def test_migration_runner_detects_checksum_drift(monkeypatch, tmp_path):
    migrations_dir = tmp_path / "db" / "migrations"
    migrations_dir.mkdir(parents=True)
    sql_file = migrations_dir / "001_init.sql"
    sql_file.write_text("SELECT 1;", encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATABASE_URL", "postgresql://postgres:password@127.0.0.1:5433/grc")
    monkeypatch.setenv("BACKFILL_EXISTING", "0")

    fake_conn = _FakeConn([("001", "deadbeef" * 8)])
    monkeypatch.setattr(runner.psycopg, "connect", lambda url: fake_conn)

    with pytest.raises(SystemExit, match="Checksum mismatch"):
        runner.main() if hasattr(runner, "main") else exec(
            Path(runner.__file__).read_text(encoding="utf-8"),
            {"__name__": "__main__", "__file__": runner.__file__},
        )
