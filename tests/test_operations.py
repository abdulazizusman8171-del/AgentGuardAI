"""Phase 9: request IDs + access logs, readiness, backup/restore drill, data retention."""

import json
import logging
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import api
from app.auth import hash_password
from app.ops import backup, retention
from app.storage import SQLiteTransactionTracker


class TestRequestLogging(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        api.tracker = SQLiteTransactionTracker(Path(self.temp_dir.name) / "ops.db")
        self.client = TestClient(api.app)

    def tearDown(self):
        self.client.close()
        self.temp_dir.cleanup()

    def test_readiness_fails_closed_when_database_is_gone(self):
        api.tracker = SQLiteTransactionTracker(Path(self.temp_dir.name) / "gone" / "x.db")
        import shutil
        shutil.rmtree(Path(self.temp_dir.name) / "gone")
        self.assertEqual(self.client.get("/health/ready").status_code, 503)

    def test_request_id_generated_and_kept(self):
        generated = self.client.get("/health").headers["x-request-id"]
        self.assertRegex(generated, r"^[0-9a-f]{32}$")
        kept = self.client.get("/health", headers={"X-Request-ID": "trace-12345678"})
        self.assertEqual(kept.headers["x-request-id"], "trace-12345678")
        unsafe = self.client.get("/health", headers={"X-Request-ID": "bad id\nwith newline"})
        self.assertNotIn("bad", unsafe.headers["x-request-id"])

    def test_access_log_has_no_query_or_body(self):
        with self.assertLogs("agentguard.access", level="INFO") as logs:
            self.client.post("/evaluate?secret=shouldnotappear", json={"recipient_address": "private.near"})
        line = json.loads(logs.output[-1].split(":", 2)[2])
        self.assertEqual(line["route"], "/evaluate")
        self.assertEqual(line["method"], "POST")
        self.assertIn("duration_ms", line)
        self.assertNotIn("shouldnotappear", logs.output[-1])
        self.assertNotIn("private.near", logs.output[-1])

    def test_readiness(self):
        self.assertEqual(self.client.get("/health/ready").json(), {"status": "ready"})


class TestBackupRestoreDrill(unittest.TestCase):

    def test_create_verify_restore_and_retention(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "live.db"
            tracker = SQLiteTransactionTracker(db)
            now = int(time.time())
            tracker.create_user("drill@example.com", *hash_password("DrillPassword123!"), now)

            first = backup.create(db, Path(temp) / "backups", keep=2, now=1_800_000_000)
            self.assertEqual(first["users"], 1)
            self.assertEqual(backup.verify(first["path"])["integrity"], "ok")

            # disaster: the live database loses its data
            connection = sqlite3.connect(db)
            with connection:
                connection.execute("DELETE FROM users")
            connection.close()
            self.assertIsNone(tracker.get_user_by_email("drill@example.com"))

            restored = backup.restore(first["path"], db)
            self.assertTrue(Path(restored["safety_copy"]).exists())
            self.assertIsNotNone(SQLiteTransactionTracker(db).get_user_by_email("drill@example.com"))

            backup.create(db, Path(temp) / "backups", keep=2, now=1_800_000_100)
            third = backup.create(db, Path(temp) / "backups", keep=2, now=1_800_000_200)
            self.assertEqual(len(list((Path(temp) / "backups").glob("agentguard-*.db"))), 2)
            self.assertEqual(len(third["removed"]), 1)

    def test_corrupt_backup_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            bad = Path(temp) / "agentguard-bad.db"
            bad.write_bytes(b"not a database")
            with self.assertRaises(Exception):
                backup.verify(bad)
            with self.assertRaises(Exception):
                backup.restore(bad, Path(temp) / "live.db")
            self.assertFalse((Path(temp) / "live.db").exists())

    def test_restore_cli_requires_confirmation(self):
        self.assertEqual(backup.main(["restore", "whatever.db"]), 2)


class TestRetention(unittest.TestCase):

    def test_old_records_purged_recent_kept(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "r.db"
            tracker = SQLiteTransactionTracker(db)
            now = 1_900_000_000
            old, recent = now - 400 * 86400, now - 10 * 86400
            connection = sqlite3.connect(db)
            with connection:
                for ts in (old, recent):
                    connection.execute(
                        "INSERT INTO agent_activity (api_key_id, user_id, transaction_id, network, amount, "
                        "recipient_address, gateway_status, decision, reasons_json, created_at) "
                        "VALUES (1, 1, 't', 'near', 1, 'x', 'PERMITTED', 'ALLOW', '[]', ?)", (ts,))
                    connection.execute(
                        "INSERT INTO sentinel_alerts (watch_id, user_id, rule, severity, title, details_json, "
                        "created_at, acknowledged_at) VALUES (1, 1, 'r', 'low', 't', '{}', ?, ?)", (ts, ts))
                connection.execute(
                    "INSERT INTO sentinel_alerts (watch_id, user_id, rule, severity, title, details_json, created_at) "
                    "VALUES (1, 1, 'r', 'high', 'unacknowledged', '{}', ?)", (old,))
            connection.close()
            self.assertEqual(retention.apply(db, now, dry_run=True)["agent_activity"], 1)
            result = retention.apply(db, now)
            self.assertEqual(result["agent_activity"], 1)
            self.assertEqual(result["sentinel_alerts"], 1)  # unacknowledged old alert is kept
            connection = sqlite3.connect(db)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM agent_activity").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM sentinel_alerts").fetchone()[0], 2)
            connection.close()


if __name__ == "__main__":
    unittest.main()


class TestScheduler(unittest.TestCase):

    def test_jobs_run_repeatedly_and_survive_failures(self):
        from app.ops.scheduler import BackgroundJobs
        runs = {"ok": 0, "bad": 0}

        def ok():
            runs["ok"] += 1

        def bad():
            runs["bad"] += 1
            raise RuntimeError("boom")

        jobs = BackgroundJobs([("ok", 1, ok), ("bad", 1, bad)]).start()
        time.sleep(2.3)
        jobs.stop()
        self.assertGreaterEqual(runs["ok"], 2)
        self.assertGreaterEqual(runs["bad"], 2)

    def test_environment_configuration(self):
        from app.ops.scheduler import jobs_from_environment
        keys = ("AGENTGUARD_SENTINEL_INTERVAL", "AGENTGUARD_BACKUP_DIR", "AGENTGUARD_RETENTION")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            self.assertEqual(jobs_from_environment(lambda: None, lambda: None), [])
            os.environ.update({"AGENTGUARD_SENTINEL_INTERVAL": "10", "AGENTGUARD_BACKUP_DIR": "/tmp/b",
                               "AGENTGUARD_RETENTION": "1"})
            jobs = jobs_from_environment(lambda: None, lambda: None)
            self.assertEqual([(n, i) for n, i, _ in jobs], [("sentinel", 30), ("backup", 86400), ("retention", 86400)])
        finally:
            for k, v in saved.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v
