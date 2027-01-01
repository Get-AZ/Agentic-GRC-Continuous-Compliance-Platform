import hashlib
import os
from pathlib import Path
import psycopg

def main() -> None:
    raw_url = os.environ.get("DATABASE_URL", "postgresql://postgres:password@127.0.0.1:5433/grc")
    db_url = raw_url.replace("postgresql+psycopg://", "postgresql://", 1)
    backfill = os.environ.get("BACKFILL_EXISTING", "0") == "1"
    files = sorted(Path("db/migrations").glob("*.sql"))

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

                if backfill and version != "005":
                    cur.execute(
                        "INSERT INTO schema_migrations (version, filename, checksum_sha256) VALUES (%s, %s, %s) ON CONFLICT (version) DO NOTHING",
                        (version, path.name, digest),
                    )
                    print(f"Backfilled {path.name} ({digest[:12]}...)")
                    continue

                statements = []
                buf = []
                in_dollar_quote = False
                dollar_tag = None
                i = 0
                n = len(sql)
                while i < n:
                    if not in_dollar_quote and sql[i] == "$":
                        end = sql.find("$", i + 1)
                        if end != -1 and all(c.isalnum() or c == "_" for c in sql[i + 1 : end]):
                            tag = sql[i : end + 1]
                            in_dollar_quote = True
                            dollar_tag = tag
                            buf.append(tag)
                            i = end + 1
                            continue
                    elif in_dollar_quote and dollar_tag and sql.startswith(dollar_tag, i):
                        buf.append(dollar_tag)
                        i += len(dollar_tag)
                        in_dollar_quote = False
                        dollar_tag = None
                        continue

                    ch = sql[i]
                    if ch == ";" and not in_dollar_quote:
                        stmt = "".join(buf).strip()
                        if stmt:
                            statements.append(stmt)
                        buf = []
                    else:
                        buf.append(ch)
                    i += 1

                tail = "".join(buf).strip()
                if tail:
                    statements.append(tail)

                for stmt in statements:
                    cleaned = "\n".join(
                        line for line in stmt.splitlines()
                        if line.strip() and not line.lstrip().startswith("--")
                    ).strip()
                    if not cleaned:
                        continue
                    cur.execute(cleaned)
                cur.execute(
                    "INSERT INTO schema_migrations (version, filename, checksum_sha256) VALUES (%s, %s, %s) ON CONFLICT (version) DO NOTHING",
                    (version, path.name, digest),
                )
                print(f"Recorded {path.name} ({digest[:12]}...)")
        conn.commit()


if __name__ == "__main__":
    main()
