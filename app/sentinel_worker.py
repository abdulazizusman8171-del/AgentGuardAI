"""Sentinel worker process.

Usage:
    python -m app.sentinel_worker              # check all watches every 300 seconds
    python -m app.sentinel_worker --once       # one pass (for cron / Render cron jobs)
    python -m app.sentinel_worker --interval 120

Configure RPC endpoints with AGENTGUARD_RPC_ETHEREUM / _BNB / _SOLANA (comma-separated,
tried in order) and SMTP with the existing AGENTGUARD_SMTP_* variables.
"""

import argparse
import json
import logging
import time

from app.chains import get_adapter
from app.sentinel import Notifier, run_once
from app.storage import SQLiteTransactionTracker


def main(argv=None):
    parser = argparse.ArgumentParser(description="AgentGuard Sentinel worker")
    parser.add_argument("--interval", type=int, default=300, help="seconds between passes (min 30)")
    parser.add_argument("--once", action="store_true", help="run one pass and exit")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    tracker = SQLiteTransactionTracker()
    notifier = Notifier()
    interval = max(30, args.interval)
    while True:
        result = run_once(tracker, get_adapter, notifier)
        logging.info(json.dumps({"event": "sentinel.pass", **result}))
        if args.once:
            return result
        time.sleep(interval)


if __name__ == "__main__":
    main()
