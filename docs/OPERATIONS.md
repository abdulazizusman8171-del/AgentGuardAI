# AgentGuardAI operations runbook

How to deploy, monitor, back up, restore and respond to incidents. Applies to the single-instance
Render deployment with SQLite on a persistent disk.

## 1. Deployment

| Setting | Value |
|---|---|
| Start command | `uvicorn app.api:app --host 0.0.0.0 --port $PORT` |
| Persistent disk | Mount at `/var/data`; store the database and backups there |
| Health check path | `/health/ready` (fails with 503 if the database cannot answer) |
| Instances | **Exactly one** while background jobs run in-process (see section 3) |

### Environment variables

| Variable | Purpose |
|---|---|
| `AGENTGUARD_COOKIE_SECURE` | `true` in production (HTTPS-only cookies) |
| `AGENTGUARD_ADMIN_EMAILS` | Comma-separated admin allowlist; empty means no admin access |
| `AGENTGUARD_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD`, `_FROM` | Email for verification, recovery and Sentinel alerts |
| `AGENTGUARD_PUBLIC_URL` | Public base URL used in emails |
| `AGENTGUARD_RPC_ETHEREUM`, `_BNB`, `_SOLANA` | Comma-separated https RPC URLs, tried in order (failover) |
| `AGENTGUARD_SENTINEL_INTERVAL` | Seconds between Sentinel passes (e.g. `300`); unset disables Sentinel |
| `AGENTGUARD_BACKUP_DIR` | e.g. `/var/data/backups`; enables a daily verified backup |
| `AGENTGUARD_BACKUP_KEEP` | Backups to keep (default 14) |
| `AGENTGUARD_RETENTION` | `1` applies the data-retention policy daily |

Use at least two RPC providers per chain, ideally from different companies, so one outage does not stop AccessShield or Sentinel.

## 2. Monitoring

| Signal | Where | Act when |
|---|---|---|
| Liveness | `GET /health` | Not 200 |
| Readiness | `GET /health/ready` | 503 (database unavailable) |
| Sentinel worker | `GET /sentinel/status` (signed in) | `healthy: false`, or `errors` rising |
| Access logs | One JSON line per request on `agentguard.access`: `request_id`, `method`, `route`, `status`, `duration_ms` | 5xx rate above 1%, or p95 latency above 2 s |
| Job logs | `agentguard.scheduler` JSON lines (`job.sentinel`, `job.backup`, `job.retention`) | Any `"ok": false` |

Every response carries `X-Request-ID`. Ask users to quote it when reporting a problem. Logs never contain query strings, request bodies, cookies or headers.

## 3. Background jobs

On Render a disk attaches to one service only, so Sentinel, backups and retention run inside the web process
(`app/ops/scheduler.py`). They are enabled by the variables above. Moving to Postgres later would allow a separate
worker (`python -m app.sentinel_worker`) and cron jobs.

## 4. Backups and restore

- **Automatic:** with `AGENTGUARD_BACKUP_DIR` set, a consistent online backup runs daily. Each backup is integrity-checked before it is kept, and old backups beyond `AGENTGUARD_BACKUP_KEEP` are removed.
- **Manual:** `python -m app.ops.backup create --dir /var/data/backups`
- **Off-site:** copy the newest backup to object storage (e.g. S3 or R2) at least weekly. A backup on the same disk does not survive losing that disk.
- **Verify a backup:** `python -m app.ops.backup verify <file>`

### Restore drill (run quarterly; the test suite also runs one on every push)

1. Stop the web service, or put it in maintenance.
2. `python -m app.ops.backup verify <backup>`
3. `python -m app.ops.backup restore <backup> --yes`. A safety copy of the current database is kept next to it.
4. Start the service, sign in, and check the approvals, trusted recipients and watchlists.
5. Record the date, the backup used and the time taken.

## 5. Data retention

| Data | Kept | Then |
|---|---|---|
| Accounts, API keys, agent policies, trusted recipients, watchlists | Until the user deletes them | — |
| Agent activity log, developer API events | 180 days | Deleted |
| AccessShield scan history | 365 days | Deleted |
| Sentinel alerts (acknowledged) | 365 days | Deleted |
| Sentinel alerts (unacknowledged) | Until acknowledged | — |
| Backups | `AGENTGUARD_BACKUP_KEEP` days (default 14) | Deleted |

Dry run: `python -m app.ops.retention --dry-run`

## 6. Incident response

**Severity levels:**
- **SEV1:** funds at risk, an authorization bypass, or leaked data. Respond immediately, 24/7.
- **SEV2:** core protection degraded, such as Sentinel down or the risk engine erroring. Respond the same day.
- **SEV3:** UI or minor issues.

1. **Detect and record.** Note the time, the request IDs, and what was seen.
2. **Contain (SEV1).**
   - Remove the affected route, or switch the service to maintenance.
   - Revoke compromised developer API keys.
   - Rotate SMTP and RPC credentials.
   - If an admin account is suspected, empty `AGENTGUARD_ADMIN_EMAILS`.
   - For on-chain vaults, the owner pauses and the guardian locks the vault.
3. **Preserve evidence.** Take a backup before changing data (`backup create`). Export the relevant logs.
4. **Fix and verify.** Patch, add a regression test that reproduces the issue, and confirm CI passes before redeploying.
5. **Notify** affected users within 72 hours of confirming a personal-data breach, and sooner where the law requires.
6. **Review** within 5 working days: the timeline, the root cause, what detected it, and the follow-up actions.

## 7. Routine security tasks

| Task | How often |
|---|---|
| Rotate SMTP and RPC credentials | Every 90 days, or immediately after staff changes |
| Review `AGENTGUARD_ADMIN_EMAILS` | Monthly |
| Restore drill | Quarterly |
| Dependency updates and CI run | Monthly |
| Review the Sentinel error rate and RPC failover logs | Weekly |
