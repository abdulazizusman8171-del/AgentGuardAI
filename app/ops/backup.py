"""SQLite online backup, verification, restore and retention (Phase 9).

    python -m app.ops.backup create  [--keep 14] [--dir backups]
    python -m app.ops.backup verify  backups/agentguard-20261216-230000.db
    python -m app.ops.backup restore backups/agentguard-20261216-230000.db --yes

Backups use SQLite's online backup API, so they are consistent while the app runs.
Every backup is integrity-checked before it is kept. Restore keeps a safety copy of
the current database first. Copy backups off the server (object storage) as well:
a backup on the same disk does not survive losing that disk.
"""

import argparse
import shutil
import sqlite3
import sys
import time
from pathlib import Path

REQUIRED_TABLES = {"users", "developer_api_keys"}  # always created at startup


def default_database() -> Path:
    from app.storage import SQLiteTransactionTracker
    return Path(SQLiteTransactionTracker().database_path)


def verify(path) -> dict:
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"Backup not found: {path}")
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        result = connection.execute("PRAGMA integrity_check").fetchone()[0]
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        users = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] if "users" in tables else None
    finally:
        connection.close()
    missing = REQUIRED_TABLES - tables
    if result != "ok" or missing:
        raise ValueError(f"Backup failed verification: integrity={result}, missing tables={sorted(missing)}")
    return {"path": str(path), "integrity": result, "tables": len(tables), "users": users}


def create(database=None, directory="backups", keep=14, now=None) -> dict:
    database = Path(database or default_database())
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now or time.time()))
    target = directory / f"agentguard-{stamp}.db"
    temp = target.with_suffix(".db.tmp")
    source = sqlite3.connect(database)
    try:
        destination = sqlite3.connect(temp)
        with destination:
            source.backup(destination)
        destination.close()
    finally:
        source.close()
    try:
        info = verify(temp)
    except ValueError:
        temp.unlink(missing_ok=True)
        raise
    temp.replace(target)
    info["path"] = str(target)
    backups = sorted(directory.glob("agentguard-*.db"))
    removed = [str(old) for old in backups[:-keep]] if keep > 0 else []
    for old in backups[:-keep] if keep > 0 else []:
        old.unlink()
    info["removed"] = removed
    return info


def restore(backup, database=None) -> dict:
    database = Path(database or default_database())
    info = verify(backup)
    if database.exists():
        safety = database.with_name(database.name + f".before-restore-{int(time.time())}")
        shutil.copy2(database, safety)
        info["safety_copy"] = str(safety)
    temp = database.with_suffix(".restore.tmp")
    shutil.copy2(backup, temp)
    temp.replace(database)
    info["restored_to"] = str(database)
    return info


def main(argv=None):
    parser = argparse.ArgumentParser(description="AgentGuard database backups")
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("create")
    c.add_argument("--dir", default="backups")
    c.add_argument("--keep", type=int, default=14)
    c.add_argument("--database")
    v = sub.add_parser("verify")
    v.add_argument("backup")
    r = sub.add_parser("restore")
    r.add_argument("backup")
    r.add_argument("--database")
    r.add_argument("--yes", action="store_true", help="confirm overwriting the live database")
    args = parser.parse_args(argv)
    if args.command == "create":
        print(create(args.database, args.dir, args.keep))
    elif args.command == "verify":
        print(verify(args.backup))
    else:
        if not args.yes:
            print("Refusing to restore without --yes (stop the app first).", file=sys.stderr)
            return 2
        print(restore(args.backup, args.database))
    return 0


if __name__ == "__main__":
    sys.exit(main())
