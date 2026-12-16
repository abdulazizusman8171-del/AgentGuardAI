"""Data retention (Phase 9). Deletes operational records older than the policy allows.

    python -m app.ops.retention            # apply the default policy
    python -m app.ops.retention --dry-run  # only count

Accounts, API keys, policies, trusted recipients and watchlists are kept until the
user deletes them. Logs and history age out (see docs/OPERATIONS.md).
"""

import argparse
import sqlite3
import time

DAY = 86400
POLICY = {
    # table: (timestamp column, days kept, extra condition)
    "agent_activity": ("created_at", 180, ""),
    "developer_api_events": ("created_at", 180, ""),
    "access_shield_scans": ("scanned_at", 365, ""),
    "sentinel_alerts": ("created_at", 365, "AND acknowledged_at IS NOT NULL"),
}


def apply(database, now=None, dry_run=False) -> dict:
    now = now or int(time.time())
    result = {}
    connection = sqlite3.connect(database)
    try:
        tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        with connection:
            for table, (column, days, extra) in POLICY.items():
                if table not in tables:
                    continue
                cutoff = now - days * DAY
                where = f"{column} < ? {extra}"
                # nosec B608: table and column names come only from the constant POLICY above, never from input
                count = connection.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", (cutoff,)).fetchone()[0]  # nosec B608
                if count and not dry_run:
                    connection.execute(f"DELETE FROM {table} WHERE {where}", (cutoff,))  # nosec B608
                result[table] = count
    finally:
        connection.close()
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="AgentGuard data retention")
    parser.add_argument("--database")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.database is None:
        from app.storage import SQLiteTransactionTracker
        args.database = SQLiteTransactionTracker().database_path
    print(apply(args.database, dry_run=args.dry_run))


if __name__ == "__main__":
    main()
