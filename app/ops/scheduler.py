"""In-process background jobs for single-instance deployments (Phase 9).

On Render (and similar hosts) a SQLite disk attaches to one service only, so the
Sentinel worker, daily backups and retention run inside the web process instead
of separate services. Enable with environment variables:

    AGENTGUARD_SENTINEL_INTERVAL=300     # seconds; unset = Sentinel off
    AGENTGUARD_BACKUP_DIR=/var/data/backups   # unset = in-process backups off
    AGENTGUARD_BACKUP_KEEP=14
    AGENTGUARD_RETENTION=1               # apply the retention policy daily

Run only ONE web instance with these enabled, or jobs will run twice.
"""

import json
import logging
import os
import threading
import time

logger = logging.getLogger("agentguard.scheduler")


class BackgroundJobs:

    def __init__(self, jobs):
        self.jobs = jobs  # list of (name, interval_seconds, callable)
        self._stop = threading.Event()
        self._threads = []

    def _loop(self, name, interval, fn):
        while not self._stop.is_set():
            started = time.time()
            try:
                result = fn()
                logger.info(json.dumps({"event": f"job.{name}", "ok": True, "result": result}, default=str))
            except Exception as error:  # one failing job must not kill the others
                logger.error(json.dumps({"event": f"job.{name}", "ok": False, "error": type(error).__name__}))
            self._stop.wait(max(1.0, interval - (time.time() - started)))

    def start(self):
        for name, interval, fn in self.jobs:
            thread = threading.Thread(target=self._loop, args=(name, interval, fn), name=f"agentguard-{name}",
                                      daemon=True)
            thread.start()
            self._threads.append(thread)
        return self

    def stop(self, timeout=5):
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout)


def jobs_from_environment(get_tracker, get_adapter_factory):
    jobs = []
    interval = os.environ.get("AGENTGUARD_SENTINEL_INTERVAL")
    if interval:
        from app.sentinel import Notifier, run_once
        notifier = Notifier()
        jobs.append(("sentinel", max(30, int(interval)),
                     lambda: run_once(get_tracker(), get_adapter_factory(), notifier)))
    backup_dir = os.environ.get("AGENTGUARD_BACKUP_DIR")
    if backup_dir:
        from app.ops import backup
        keep = int(os.environ.get("AGENTGUARD_BACKUP_KEEP", "14"))
        jobs.append(("backup", 86400,
                     lambda: backup.create(get_tracker().database_path, backup_dir, keep)))
    if os.environ.get("AGENTGUARD_RETENTION") == "1":
        from app.ops import retention
        jobs.append(("retention", 86400, lambda: retention.apply(get_tracker().database_path)))
    return jobs
