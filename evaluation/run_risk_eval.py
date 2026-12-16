"""Measure AgentGuard Core detection quality against a labelled scenario set.

Scoring rules:
  * benign case    -> false positive if the engine BLOCKs it
  * malicious case -> false negative if the engine ALLOWs it
  REQUIRE_CONFIRMATION counts as safe for both, because a human reviews it.

Every case is sent through the real API (/intelligence) as a logged-in user whose
server-side trusted-recipient list holds exactly the recipients marked
``trusted_by_user``. The caller's own ``recipient_known`` claim is sent unchanged,
so the evaluation also measures whether caller-asserted trust is ignored (finding F-1).

Usage:  python -m evaluation.run_risk_eval   (from the repository root)
Writes evaluation/RESULTS.md and exits 1 if any false negative is found.
"""

import json
import sys
from collections import Counter
from pathlib import Path

import os
import tempfile
import time

from fastapi.testclient import TestClient

from app import api
from app.auth import hash_password
from app.storage import SQLiteTransactionTracker

HERE = Path(__file__).resolve().parent


def _client():
    os.environ.setdefault("AGENTGUARD_COOKIE_SECURE", "false")
    workdir = tempfile.mkdtemp(prefix="agentguard-eval-")
    api.tracker = SQLiteTransactionTracker(Path(workdir) / "eval.db")
    now = int(time.time())
    password_hash, password_salt = hash_password("EvaluationPassword123!")
    user_id = api.tracker.create_user("eval@example.com", password_hash, password_salt, now)
    api.tracker.verify_user_email(user_id, now)
    client = TestClient(api.app)
    client.post("/auth/login", json={"email": "eval@example.com", "password": "EvaluationPassword123!"})
    return client, user_id


def run():
    data = json.loads((HERE / "risk_eval_dataset.json").read_text(encoding="utf-8"))
    client, user_id = _client()
    rows, matrix = [], Counter()
    for index, case in enumerate(data["cases"]):
        tx = {k: v for k, v in case["transaction"].items() if not k.startswith("_")}
        tx["transaction_id"] = f"eval-{index}-{case['id']}"
        api.BLOCKED_RECIPIENTS = case["transaction"].get("_blocklist", [])
        if case.get("trusted_by_user"):
            api.tracker.add_trusted_recipient(user_id, tx["network"], tx["recipient_address"], "", int(time.time()))
        response = client.post("/intelligence", json=tx)
        if case.get("trusted_by_user"):
            for item in api.tracker.list_trusted_recipients(user_id):
                api.tracker.remove_trusted_recipient(user_id, item["id"])
        if response.status_code != 200:
            raise RuntimeError(f"{case['id']}: HTTP {response.status_code} {response.text}")
        report = response.json()["security_report"]
        decision = report["decision"]
        if case["label"] == "benign":
            outcome = "FALSE POSITIVE" if decision == "BLOCK" else "ok"
        else:
            outcome = "FALSE NEGATIVE" if decision == "ALLOW" else "ok"
        matrix[(case["label"], decision)] += 1
        rows.append((case, decision, report["risk_score"], outcome))
    api.BLOCKED_RECIPIENTS = []
    return data, rows, matrix


def main():
    data, rows, matrix = run()
    benign = [r for r in rows if r[0]["label"] == "benign"]
    malicious = [r for r in rows if r[0]["label"] == "malicious"]
    fp = [r for r in benign if r[3] != "ok"]
    fn = [r for r in malicious if r[3] != "ok"]

    lines = [
        "# AgentGuard Core risk evaluation",
        "",
        f"Dataset version {data['version']}: {len(rows)} labelled scenarios "
        f"({len(benign)} benign, {len(malicious)} malicious), spending limit {data['max_amount']}.",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| False-positive rate (benign wrongly BLOCKed) | {len(fp)}/{len(benign)} ({100*len(fp)/len(benign):.0f}%) |",
        f"| False-negative rate (malicious wrongly ALLOWed) | {len(fn)}/{len(malicious)} ({100*len(fn)/len(malicious):.0f}%) |",
        f"| Malicious caught by BLOCK | {matrix[('malicious','BLOCK')]} |",
        f"| Malicious sent to human confirmation | {matrix[('malicious','REQUIRE_CONFIRMATION')]} |",
        f"| Benign sent to human confirmation | {matrix[('benign','REQUIRE_CONFIRMATION')]} |",
        "",
        "| ID | Label | Category | Scenario | Decision | Score | Outcome |",
        "|---|---|---|---|---|---|---|",
    ]
    for case, decision, score, outcome in rows:
        mark = f"**{outcome}**" if outcome != "ok" else outcome
        lines.append(f"| {case['id']} | {case['label']} | {case['category']} | {case['description']} "
                     f"| {decision} | {score} | {mark} |")
    (HERE / "RESULTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:12]))
    for case, decision, score, outcome in fp + fn:
        print(f"  {outcome}: {case['id']} {case['description']} -> {decision}")
    return 1 if fn else 0


if __name__ == "__main__":
    sys.exit(main())
