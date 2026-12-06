import os
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import api
from app.auth import hash_password
from app.storage import SQLiteTransactionTracker


class TestAdminControlCenter(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tracker = SQLiteTransactionTracker(Path(self.temp_dir.name) / "admin_test.db")
        self.original_tracker = api.tracker
        self.original_cookie_secure = os.environ.get("AGENTGUARD_COOKIE_SECURE")
        os.environ["AGENTGUARD_COOKIE_SECURE"] = "false"
        api.tracker = self.tracker
        self.client = TestClient(api.app)
        self.password = "SecurePassword123!"
        password_hash, password_salt = hash_password(self.password)
        now = int(time.time())
        self.admin_id = self.tracker.create_user("root@example.com", password_hash, password_salt, now)
        self.user_id = self.tracker.create_user("member@example.com", password_hash, password_salt, now)
        self.tracker.verify_user_email(self.admin_id, now)
        self.tracker.verify_user_email(self.user_id, now)

    def tearDown(self):
        self.client.close()
        api.tracker = self.original_tracker
        if self.original_cookie_secure is None:
            os.environ.pop("AGENTGUARD_COOKIE_SECURE", None)
        else:
            os.environ["AGENTGUARD_COOKIE_SECURE"] = self.original_cookie_secure
        self.temp_dir.cleanup()

    def login(self, email):
        response = self.client.post("/auth/login", json={"email": email, "password": self.password})
        self.assertEqual(response.status_code, 200)
        return response

    def test_admin_routes_require_authentication(self):
        with patch.dict(os.environ, {"AGENTGUARD_ADMIN_EMAILS": "root@example.com"}):
            self.assertEqual(self.client.get("/admin/control-center").status_code, 401)
            self.assertEqual(self.client.get("/admin/api/overview").status_code, 401)

    def test_authenticated_non_admin_is_forbidden(self):
        with patch.dict(os.environ, {"AGENTGUARD_ADMIN_EMAILS": "root@example.com"}):
            self.login("member@example.com")
            self.assertEqual(self.client.get("/admin/control-center").status_code, 403)
            self.assertEqual(self.client.get("/admin/api/overview").status_code, 403)

    def test_allowlisted_admin_can_view_private_portal_and_aggregate_metrics(self):
        with patch.dict(os.environ, {"AGENTGUARD_ADMIN_EMAILS": " ROOT@example.com "}):
            self.login("root@example.com")
            page = self.client.get("/admin/control-center")
            self.assertEqual(page.status_code, 200)
            self.assertIn("no-store", page.headers.get("cache-control", ""))
            self.assertIn("Admin Control Center", page.text)
            data = self.client.get("/admin/api/overview?days=30")
            self.assertEqual(data.status_code, 200)
            self.assertIn("no-store", data.headers.get("cache-control", ""))
            payload = data.json()
            self.assertEqual(payload["users"]["total"], 2)
            self.assertEqual(payload["users"]["verified"], 2)
            self.assertEqual(payload["users"]["unverified"], 0)

    def test_missing_allowlist_fails_closed(self):
        with patch.dict(os.environ, {"AGENTGUARD_ADMIN_EMAILS": ""}):
            self.login("root@example.com")
            self.assertEqual(self.client.get("/admin/api/overview").status_code, 403)


    def test_admin_analytics_never_invokes_schema_migration(self):
        with patch.object(self.tracker, "_ensure_assessments_table", side_effect=AssertionError("analytics invoked schema migration")):
            result = self.tracker.get_platform_admin_overview(int(time.time()), days=30)
        self.assertIn("transaction_assessments_in_period", result)

    def test_missing_assessment_table_is_not_created_by_analytics(self):
        with closing(self.tracker._connect()) as connection:
            connection.execute("DROP TABLE IF EXISTS transaction_assessments")
            connection.commit()

        result = self.tracker.get_platform_admin_overview(int(time.time()), days=30)
        self.assertEqual(result["transaction_assessments_in_period"], 0)

        with closing(self.tracker._connect()) as connection:
            exists = connection.execute("""
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'transaction_assessments'
            """).fetchone()
        self.assertIsNone(exists)

    def test_missing_assessed_at_column_returns_zero_without_migration(self):
        with closing(self.tracker._connect()) as connection:
            connection.execute("DROP TABLE IF EXISTS transaction_assessments")
            connection.execute("CREATE TABLE transaction_assessments (id INTEGER PRIMARY KEY)")
            connection.commit()

        with patch.object(self.tracker, "_ensure_assessments_table", side_effect=AssertionError("analytics invoked schema migration")):
            result = self.tracker.get_platform_admin_overview(int(time.time()), days=30)
        self.assertEqual(result["transaction_assessments_in_period"], 0)

        with closing(self.tracker._connect()) as connection:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(transaction_assessments)").fetchall()}
        self.assertEqual(columns, {"id"})

    def test_analytics_period_is_validated(self):
        with patch.dict(os.environ, {"AGENTGUARD_ADMIN_EMAILS": "root@example.com"}):
            self.login("root@example.com")
            self.assertEqual(self.client.get("/admin/api/overview?days=0").status_code, 422)
            self.assertEqual(self.client.get("/admin/api/overview?days=91").status_code, 422)


if __name__ == "__main__":
    unittest.main()
