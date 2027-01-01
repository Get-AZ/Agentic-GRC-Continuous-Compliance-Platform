import hashlib
import os
from pathlib import Path
import psycopg

db_url = os.environ.get("DATABASE_URL", "postgresql://postgres:password@127.0.0.1:5433/grc")
db_url = db_url.replace("postgresql+psycopg://", "postgresql://", 1)
backfill = os.environ.get("BACKFILL_EXISTING", "0") == "1"

files = sorted(Path("db/migrations").glob("*.sql"))


def main() -> None:
    with psycopg.connect(db_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    checksum_sha256 TEXT NOT NULL,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
                )
                """
            )
            cur.execute("SELECT version, checksum_sha256 FROM schema_migrations")
            applied = {row[0]: row[1] for row in cur.fetchall()}

            for path in files:
                version = path.name.split("_", 1)[0]
                sql = path.read_text(encoding="utf-8")
                digest = hashlib.sha256(path.read_bytes()).hexdigest()

                if version in applied:
                    if applied[version] != digest:
                        raise SystemExit(f"Checksum mismatch for {path.name}")
                    continue

                if not backfill or version == "005":
                    cur.execute(sql)
                cur.execute(
                    "INSERT INTO schema_migrations (version, filename, checksum_sha256) VALUES (%s, %s, %s)",
                    (version, path.name, digest),
                )
                print(f"Recorded {path.name} ({digest[:12]}...)")
        conn.commit()


if __name__ == "__main__":
    main()
