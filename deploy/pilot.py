"""Initialize private pilot volumes and run schema migrations."""

import os
import sys
from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from pathlib import Path
from secrets import token_urlsafe
from tempfile import NamedTemporaryFile

ROOT = Path("/run/pilot")
APP_UID = 10001


def secret(path: Path, contents: str, uid: int, gid: int) -> None:
    if not path.exists():
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
        with os.fdopen(descriptor, "w", encoding="ascii") as output:
            output.write(contents + "\n")
        os.chown(path, uid, gid)


def seed() -> None:
    for name, uid in (("app", APP_UID), ("db", 999), ("objects", APP_UID), ("redis", 999)):
        directory = ROOT / name
        directory.mkdir(exist_ok=True)
        os.chown(directory, uid, APP_UID)
        directory.chmod(0o750)
    secret(ROOT / "db/admin", token_urlsafe(32), 999, APP_UID)
    secret(ROOT / "db/migrator", token_urlsafe(32), 999, APP_UID)
    secret(ROOT / "app/runtime", token_urlsafe(32), APP_UID, APP_UID)
    secret(ROOT / "app/bootstrap", token_urlsafe(32), APP_UID, APP_UID)
    secret(ROOT / "app/document-key", b64encode(os.urandom(32)).decode(), APP_UID, APP_UID)
    secret(ROOT / "objects/password", token_urlsafe(32), APP_UID, APP_UID)
    secret(ROOT / "redis/password", token_urlsafe(32), 999, APP_UID)
    object_directory = Path("/objects-data/filerldb2")
    object_directory.mkdir(exist_ok=True)
    for path in (Path("/cli-state"), Path("/objects-data"), object_directory):
        os.chown(path, APP_UID, APP_UID)
        path.chmod(0o700)


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="ascii").strip()


def migrate() -> None:
    import psycopg
    from alembic import command
    from alembic.config import Config
    from psycopg import sql
    from sqlalchemy.engine import URL

    with psycopg.connect(host="postgres", dbname="pentest", user="postgres", password=read("db/admin")) as connection:
        for role, password in (
            ("pentest_agent_runtime", None),
            ("pentest_login", read("app/runtime")),
            ("pentest_migrator", read("db/migrator")),
        ):
            if not connection.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,)).fetchone():
                declaration = sql.SQL("NOLOGIN") if password is None else sql.SQL("LOGIN PASSWORD {}").format(sql.Literal(password))
                connection.execute(sql.SQL("CREATE ROLE {} {} NOSUPERUSER NOBYPASSRLS")
                                   .format(sql.Identifier(role), declaration))
        connection.execute("GRANT pentest_agent_runtime TO pentest_login")
        connection.execute("GRANT CREATE ON DATABASE pentest TO pentest_migrator")
        connection.execute("GRANT CREATE ON SCHEMA public TO pentest_migrator")
    url = URL.create("postgresql+psycopg", username="pentest_migrator", password=read("db/migrator"),
                     host="postgres", database="pentest")
    os.environ["PENTEST_AGENT_MIGRATION_URL"] = url.render_as_string(hide_password=False)
    command.upgrade(Config("/app/backend/alembic.ini"), "head")


def restore_document_key(encoded: str) -> None:
    """Replace the generated document key in the mounted recovery volume."""
    try:
        material = b64decode(encoded.strip(), validate=True)
    except (Base64Error, ValueError):
        material = b""
    if len(encoded) > 128 or len(material) != 32:
        raise ValueError("Expected a base64-encoded 32-byte document key")

    directory = ROOT / "app"
    temporary = None
    try:
        with NamedTemporaryFile("w", encoding="ascii", dir=directory, prefix=".document-key-", delete=False) as output:
            temporary = Path(output.name)
            output.write(b64encode(material).decode() + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.chown(temporary, APP_UID, APP_UID)
        temporary.chmod(0o440)
        temporary.replace(directory / "document-key")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def sweep_evidence() -> None:
    import psycopg

    with psycopg.connect(host="postgres", dbname="pentest", user="postgres", password=read("db/admin")) as connection:
        removed = connection.execute("SELECT pentest_agent.sweep_evidence_retention()").fetchone()[0]
    print(f"Proyecciones retiradas: {removed}")


def sweep_all() -> None:
    import json
    import psycopg

    with psycopg.connect(host="postgres", dbname="pentest", user="postgres", password=read("db/admin")) as connection:
        summary = connection.execute("SELECT pentest_agent.sweep_all_retention()").fetchone()[0]
    print(json.dumps(summary, sort_keys=True))


def export_tombstones() -> None:
    import csv
    import psycopg

    with psycopg.connect(host="postgres", dbname="pentest", user="postgres", password=read("db/admin")) as connection:
        rows = connection.execute("""
            SELECT user_id, pseudonym, reason_code, executed_at
            FROM pentest_agent.dsar_tombstone
            ORDER BY executed_at, user_id
        """).fetchall()
    writer = csv.writer(sys.stdout)
    writer.writerow(["user_id", "pseudonym", "reason_code", "executed_at"])
    for row in rows:
        writer.writerow([str(row[0]), row[1], row[2], row[3].isoformat()])


def export_incident_bundle(org_id: str) -> None:
    from datetime import datetime, timezone
    from hashlib import sha256
    import json
    from uuid import UUID
    import psycopg

    parsed_org = UUID(org_id)
    with psycopg.connect(host="postgres", dbname="pentest", user="postgres", password=read("db/admin")) as connection:
        events = connection.execute("""
            SELECT id, seq, actor_id, event_type, resource_type, resource_id,
                   request_id, metadata_json, prev_hash, event_hash, occurred_at
            FROM pentest_agent.security_audit_event
            WHERE org_id = %s
            ORDER BY seq ASC
        """, (parsed_org,)).fetchall()
        stops = connection.execute("""
            SELECT revision, enabled, actor_id, reason, created_at
            FROM pentest_agent.organization_stop_event
            WHERE org_id = %s
            ORDER BY revision ASC
        """, (parsed_org,)).fetchall()
    payload = {
        "schema_version": "kronshield-incident-bundle-v1",
        "org_id": str(parsed_org),
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "audit_events": [
            {
                "id": str(r[0]), "seq": r[1], "actor_id": str(r[2]) if r[2] else None,
                "event_type": r[3], "resource_type": r[4], "resource_id": r[5],
                "request_id": str(r[6]) if r[6] else None, "metadata": r[7],
                "prev_hash": r[8], "event_hash": r[9], "occurred_at": r[10].isoformat(),
            }
            for r in events
        ],
        "stop_events": [
            {
                "revision": r[0], "enabled": r[1], "actor_id": str(r[2]),
                "reason": r[3], "created_at": r[4].isoformat(),
            }
            for r in stops
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    payload["bundle_sha256"] = sha256(canonical).hexdigest()
    print(json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    if sys.argv[1] == "restore-document-key":
        restore_document_key(sys.stdin.read(129))
    elif sys.argv[1] == "export-incident-bundle":
        export_incident_bundle(sys.argv[2])
    else:
        {
            "seed": seed,
            "migrate": migrate,
            "sweep-evidence": sweep_evidence,
            "sweep-all": sweep_all,
            "export-tombstones": export_tombstones,
        }[sys.argv[1]]()
