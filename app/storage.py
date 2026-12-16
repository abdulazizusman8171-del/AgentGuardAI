import sqlite3
import json
import secrets
import hashlib
from pathlib import Path
from contextlib import closing


class SQLiteTransactionTracker:

    def __init__(self, database_path=None):

        if database_path is None:
            project_root = Path(__file__).resolve().parent.parent
            database_path = project_root / "data" / "agentguard.db"

        self.database_path = Path(database_path)

        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self._initialize_database()

    def _connect(self):
        connection = sqlite3.connect(self.database_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _initialize_database(self):
        with closing(self._connect()) as connection:
            with connection:

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS processed_transactions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        transaction_id TEXT NOT NULL UNIQUE,
                        processed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS inspected_transactions (
                        transaction_id TEXT PRIMARY KEY,
                        inspected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS pending_approvals (
                        approval_id TEXT PRIMARY KEY,
                        transaction_id TEXT NOT NULL,
                        transaction_json TEXT NOT NULL,
                        fingerprint TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'PENDING'
                            CHECK (
                                status IN (
                                    'PENDING',
                                    'APPROVED',
                                    'CONSUMED',
                                    'EXPIRED'
                                )
                            ),
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        approved_at INTEGER,
                        consumed_at INTEGER
                    )
                """)

                # EIP-712 wallet authorization nonces (persistent, owner-scoped, one-time).
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS wallet_authorization_nonces (
                        nonce_hash TEXT PRIMARY KEY,
                        user_id INTEGER NOT NULL,
                        wallet_address TEXT NOT NULL,
                        chain_id INTEGER NOT NULL,
                        intent_hash TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        used_at INTEGER,
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)
                # Session-bind AAE nonces. Existing rows remain NULL and are
                # intentionally unusable by the session-bound consumption paths.
                nonce_columns = {
                    row[1] for row in connection.execute(
                        "PRAGMA table_info(wallet_authorization_nonces)"
                    ).fetchall()
                }
                if "session_id" not in nonce_columns:
                    connection.execute("""
                        ALTER TABLE wallet_authorization_nonces
                        ADD COLUMN session_id INTEGER
                        REFERENCES user_sessions(id)
                    """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_wallet_auth_nonce_user_expiry
                    ON wallet_authorization_nonces(user_id, expires_at)
                """)
                connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_wallet_auth_nonce_session
                    ON wallet_authorization_nonces(session_id, used_at)
                """)

                # PERSONAL USER ACCOUNTS
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                        password_hash TEXT NOT NULL,
                        password_salt TEXT NOT NULL,
                        approval_key_hash TEXT,
                        email_verified INTEGER NOT NULL DEFAULT 0,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    )
                """)

                # ACCESSSHIELD SCANS (Phase 3)
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS access_shield_scans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        network TEXT NOT NULL,
                        account TEXT NOT NULL,
                        scanned_at INTEGER NOT NULL,
                        summary_json TEXT NOT NULL,
                        permissions_json TEXT NOT NULL,
                        changes_json TEXT NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)
                connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_access_shield_target
                    ON access_shield_scans(user_id, network, account, id)
                """)

                # SENTINEL (Phase 4): watchlists, alerts, worker heartbeat
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS sentinel_watches (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        network TEXT NOT NULL,
                        account TEXT NOT NULL,
                        label TEXT NOT NULL DEFAULT '',
                        rules_json TEXT NOT NULL,
                        webhook_url TEXT,
                        webhook_secret TEXT,
                        email_alerts INTEGER NOT NULL DEFAULT 1,
                        active INTEGER NOT NULL DEFAULT 1,
                        last_snapshot_json TEXT,
                        last_checked_at INTEGER,
                        last_error TEXT,
                        created_at INTEGER NOT NULL,
                        UNIQUE (user_id, network, account),
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS sentinel_alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        watch_id INTEGER NOT NULL,
                        user_id INTEGER NOT NULL,
                        rule TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        title TEXT NOT NULL,
                        details_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        acknowledged_at INTEGER,
                        delivered_json TEXT NOT NULL DEFAULT '{}',
                        FOREIGN KEY (watch_id) REFERENCES sentinel_watches(id),
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)
                connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_sentinel_alerts_user
                    ON sentinel_alerts(user_id, id)
                """)
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS sentinel_heartbeat (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        last_run_at INTEGER NOT NULL,
                        watches_checked INTEGER NOT NULL,
                        alerts_created INTEGER NOT NULL,
                        errors INTEGER NOT NULL
                    )
                """)

                # AGENT ACTIVITY LOG (Phase 7)
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS agent_activity (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        api_key_id INTEGER NOT NULL,
                        user_id INTEGER NOT NULL,
                        transaction_id TEXT NOT NULL,
                        network TEXT NOT NULL,
                        amount REAL NOT NULL,
                        recipient_address TEXT NOT NULL,
                        gateway_status TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        reasons_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        FOREIGN KEY (api_key_id) REFERENCES developer_api_keys(id)
                    )
                """)
                connection.execute("""
                    CREATE INDEX IF NOT EXISTS idx_agent_activity_key
                    ON agent_activity(api_key_id, id)
                """)

                # PER-AGENT POLICIES (Phase 7: limits bound to each developer API key)
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS agent_key_policies (
                        api_key_id INTEGER PRIMARY KEY,
                        user_id INTEGER NOT NULL,
                        max_transaction_amount REAL,
                        daily_limit REAL,
                        allowed_networks TEXT,
                        always_require_approval INTEGER NOT NULL DEFAULT 0,
                        updated_at INTEGER NOT NULL,
                        FOREIGN KEY (api_key_id) REFERENCES developer_api_keys(id),
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS agent_permitted_volume (
                        api_key_id INTEGER NOT NULL,
                        day INTEGER NOT NULL,
                        amount REAL NOT NULL DEFAULT 0,
                        PRIMARY KEY (api_key_id, day),
                        FOREIGN KEY (api_key_id) REFERENCES developer_api_keys(id)
                    )
                """)

                # TRUSTED RECIPIENTS (server-side recipient trust, finding F-1)
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS trusted_recipients (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        network TEXT NOT NULL,
                        address TEXT NOT NULL,
                        label TEXT NOT NULL DEFAULT '',
                        created_at INTEGER NOT NULL,
                        UNIQUE (user_id, network, address),
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)

                # DEVELOPER API KEYS
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS developer_api_keys (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        name TEXT NOT NULL,
                        key_hash TEXT NOT NULL UNIQUE,
                        key_prefix TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        last_used_at INTEGER,
                        revoked_at INTEGER,
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_developer_api_keys_user
                    ON developer_api_keys(user_id)
                """)

                # DEVELOPER API ANALYTICS EVENTS
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS developer_api_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        api_key_id INTEGER NOT NULL,
                        event_type TEXT NOT NULL CHECK (
                            event_type IN (
                                'INSPECTION',
                                'RATE_LIMIT'
                            )
                        ),
                        gateway_status TEXT CHECK (
                            gateway_status IS NULL OR gateway_status IN (
                                'PERMITTED',
                                'APPROVAL_REQUIRED',
                                'REJECTED'
                            )
                        ),
                        risk_score INTEGER CHECK (
                            risk_score IS NULL OR
                            (risk_score >= 0 AND risk_score <= 100)
                        ),
                        duplicate_inspection INTEGER NOT NULL DEFAULT 0
                            CHECK (duplicate_inspection IN (0, 1)),
                        http_status INTEGER NOT NULL,
                        created_at INTEGER NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users(id),
                        FOREIGN KEY (api_key_id)
                            REFERENCES developer_api_keys(id)
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_developer_api_events_user_time
                    ON developer_api_events(user_id, created_at DESC)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_developer_api_events_key_time
                    ON developer_api_events(api_key_id, created_at DESC)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_developer_api_events_type
                    ON developer_api_events(user_id, event_type, gateway_status)
                """)

                # USER AUTHENTICATION SESSIONS
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS user_sessions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        token_hash TEXT NOT NULL UNIQUE,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        revoked_at INTEGER,
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_user_sessions_user
                    ON user_sessions(user_id)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_user_sessions_expiry
                    ON user_sessions(expires_at)
                """)

                # EMAIL VERIFICATION AND APPROVAL KEY RECOVERY TOKENS
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS account_tokens (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        token_hash TEXT NOT NULL UNIQUE,
                        purpose TEXT NOT NULL CHECK (
                            purpose IN (
                                'EMAIL_VERIFICATION',
                                'APPROVAL_KEY_RECOVERY',
                                'PASSWORD_RESET'
                            )
                        ),
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        used_at INTEGER,
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)

                # Migrate existing databases to support password reset tokens.
                token_schema = connection.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='account_tokens'"
                ).fetchone()

                if token_schema and 'PASSWORD_RESET' not in token_schema[0]:
                    connection.execute("""
                        CREATE TABLE account_tokens_new (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            user_id INTEGER NOT NULL,
                            token_hash TEXT NOT NULL UNIQUE,
                            purpose TEXT NOT NULL CHECK (
                                purpose IN (
                                    'EMAIL_VERIFICATION',
                                    'APPROVAL_KEY_RECOVERY',
                                    'PASSWORD_RESET'
                                )
                            ),
                            created_at INTEGER NOT NULL,
                            expires_at INTEGER NOT NULL,
                            used_at INTEGER,
                            FOREIGN KEY (user_id) REFERENCES users(id)
                        )
                    """)

                    connection.execute("""
                        INSERT INTO account_tokens_new (
                            id, user_id, token_hash, purpose,
                            created_at, expires_at, used_at
                        )
                        SELECT
                            id, user_id, token_hash, purpose,
                            created_at, expires_at, used_at
                        FROM account_tokens
                    """)

                    connection.execute("DROP TABLE account_tokens")
                    connection.execute(
                        "ALTER TABLE account_tokens_new RENAME TO account_tokens"
                    )
                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_account_tokens_user_purpose
                    ON account_tokens(user_id, purpose)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_account_tokens_expiry
                    ON account_tokens(expires_at)
                """)

                # Add ownership to existing approvals without deleting records.
                approval_columns = {
                    row[1] for row in connection.execute(
                        "PRAGMA table_info(pending_approvals)"
                    ).fetchall()
                }

                if "owner_user_id" not in approval_columns:
                    connection.execute("""
                        ALTER TABLE pending_approvals
                        ADD COLUMN owner_user_id INTEGER
                        REFERENCES users(id)
                    """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_pending_approvals_transaction
                    ON pending_approvals(transaction_id)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_pending_approvals_owner
                    ON pending_approvals(owner_user_id)
                """)


                # PERSISTENT NEAR WALLET BEHAVIOUR INVESTIGATION HISTORY
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS wallet_behavior_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        account_id TEXT NOT NULL,
                        network TEXT NOT NULL CHECK (
                            network IN ('mainnet', 'testnet')
                        ),
                        risk_score INTEGER NOT NULL CHECK (
                            risk_score >= 0 AND risk_score <= 100
                        ),
                        risk_level TEXT NOT NULL CHECK (
                            risk_level IN ('LOW', 'MEDIUM', 'HIGH')
                        ),
                        transaction_count INTEGER NOT NULL,
                        created_at INTEGER NOT NULL,
                        report_json TEXT NOT NULL
                    )
                """)

                # Safely add ownership to existing wallet history records.
                wallet_history_columns = {
                    row[1] for row in connection.execute(
                        "PRAGMA table_info(wallet_behavior_history)"
                    ).fetchall()
                }

                if "owner_user_id" not in wallet_history_columns:
                    connection.execute("""
                        ALTER TABLE wallet_behavior_history
                        ADD COLUMN owner_user_id INTEGER
                        REFERENCES users(id)
                    """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_wallet_behavior_history_owner
                    ON wallet_behavior_history(
                        owner_user_id, account_id, network, created_at DESC
                    )
                """)
                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_wallet_behavior_history_account
                    ON wallet_behavior_history(
                        account_id, network, created_at DESC
                    )
                """)

                # V7: ORGANIZATION AND MEMBERSHIP FOUNDATION
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS organizations (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL CHECK (
                            length(trim(name)) BETWEEN 2 AND 120
                        ),
                        created_by INTEGER NOT NULL,
                        status TEXT NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'SUSPENDED', 'CLOSED')),
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL,
                        FOREIGN KEY (created_by) REFERENCES users(id)
                    )
                """)

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS organization_members (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        organization_id INTEGER NOT NULL,
                        user_id INTEGER NOT NULL,
                        role TEXT NOT NULL CHECK (
                            role IN (
                                'OWNER',
                                'ADMINISTRATOR',
                                'SECURITY_OFFICER',
                                'DEVELOPER',
                                'VIEWER'
                            )
                        ),
                        status TEXT NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REMOVED')),
                        joined_at INTEGER NOT NULL,
                        UNIQUE (organization_id, user_id),
                        FOREIGN KEY (organization_id)
                            REFERENCES organizations(id) ON DELETE CASCADE,
                        FOREIGN KEY (user_id)
                            REFERENCES users(id) ON DELETE CASCADE
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_organization_members_user
                    ON organization_members(user_id, status)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_organization_members_org
                    ON organization_members(organization_id, status, role)
                """)
                # V7: SECURE ORGANIZATION INVITATIONS
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS organization_invitations (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        organization_id INTEGER NOT NULL,
                        email TEXT NOT NULL CHECK (
                            length(trim(email)) BETWEEN 5 AND 254
                        ),
                        role TEXT NOT NULL CHECK (
                            role IN (
                                'ADMINISTRATOR',
                                'SECURITY_OFFICER',
                                'DEVELOPER',
                                'VIEWER'
                            )
                        ),
                        token_hash TEXT NOT NULL UNIQUE,
                        invited_by INTEGER NOT NULL,
                        status TEXT NOT NULL DEFAULT 'PENDING'
                            CHECK (
                                status IN (
                                    'PENDING',
                                    'ACCEPTED',
                                    'EXPIRED',
                                    'REVOKED'
                                )
                            ),
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        accepted_at INTEGER,
                        accepted_by_user_id INTEGER,
                        CHECK (expires_at > created_at),
                        FOREIGN KEY (organization_id)
                            REFERENCES organizations(id) ON DELETE CASCADE,
                        FOREIGN KEY (invited_by)
                            REFERENCES users(id),
                        FOREIGN KEY (accepted_by_user_id)
                            REFERENCES users(id)
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_org_invitations_org_status
                    ON organization_invitations(
                        organization_id, status
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_org_invitations_email
                    ON organization_invitations(email, status)
                """)
    def _validate_transaction_id(self, transaction_id):

        if not isinstance(transaction_id, str) or not transaction_id.strip():
            raise ValueError("Transaction ID must be non-empty text")

        return transaction_id.strip()

    def is_duplicate(self, transaction_id):

        transaction_id = self._validate_transaction_id(transaction_id)

        with closing(self._connect()) as connection:
            result = connection.execute(
                """
                SELECT 1
                FROM processed_transactions
                WHERE transaction_id = ?
                """,
                (transaction_id,)
            ).fetchone()

        return result is not None

    def mark_processed(self, transaction_id):

        transaction_id = self._validate_transaction_id(transaction_id)

        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO processed_transactions
                    (transaction_id)
                    VALUES (?)
                    """,
                    (transaction_id,)
                )

    def claim_processed(self, transaction_id):
        """Atomically claim a transaction ID for simulated processing."""

        transaction_id = self._validate_transaction_id(transaction_id)

        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO processed_transactions
                    (transaction_id)
                    VALUES (?)
                    """,
                    (transaction_id,)
                )

        return cursor.rowcount == 1

    def register_inspection(self, transaction_id):

        transaction_id = self._validate_transaction_id(transaction_id)

        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO inspected_transactions
                    (transaction_id)
                    VALUES (?)
                    """,
                    (transaction_id,)
                )

        return cursor.rowcount == 1

    def is_inspected(self, transaction_id):

        transaction_id = self._validate_transaction_id(transaction_id)

        with closing(self._connect()) as connection:
            result = connection.execute(
                """
                SELECT 1
                FROM inspected_transactions
                WHERE transaction_id = ?
                """,
                (transaction_id,)
            ).fetchone()

        return result is not None

    def create_pending_approval(
        self,
        approval_id,
        transaction_id,
        transaction_json,
        fingerprint,
        created_at,
        expires_at,
        owner_user_id=None
    ):

        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO pending_approvals (
                        approval_id,
                        transaction_id,
                        transaction_json,
                        fingerprint,
                        created_at,
                        expires_at,
                        owner_user_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        approval_id,
                        transaction_id,
                        transaction_json,
                        fingerprint,
                        created_at,
                        expires_at,
                        owner_user_id
                    )
                )
    def create_wallet_authorization_nonce(
        self, nonce_hash, user_id, wallet_address, chain_id, intent_hash,
        created_at, expires_at, session_id
    ):
        if type(session_id) is not int or session_id <= 0:
            raise ValueError("A valid authenticated session ID is required")
        with closing(self._connect()) as connection:
            with connection:
                session = connection.execute(
                    """
                    SELECT 1 FROM user_sessions
                    WHERE id = ? AND user_id = ?
                      AND revoked_at IS NULL AND expires_at > ?
                    """,
                    (session_id, user_id, created_at),
                ).fetchone()
                if session is None:
                    raise ValueError("Authenticated session is invalid or expired")
                connection.execute(
                    """
                    INSERT INTO wallet_authorization_nonces (
                        nonce_hash, user_id, wallet_address, chain_id,
                        intent_hash, created_at, expires_at, session_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        nonce_hash, user_id, wallet_address, chain_id,
                        intent_hash, created_at, expires_at, session_id
                    ),
                )

    def consume_wallet_authorization_nonce(
        self, nonce_hash, user_id, wallet_address, chain_id,
        intent_hash, expires_at, now, session_id
    ):
        if type(session_id) is not int or session_id <= 0:
            return False
        with closing(self._connect()) as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                session = connection.execute(
                    """
                    SELECT 1 FROM user_sessions
                    WHERE id = ? AND user_id = ?
                      AND revoked_at IS NULL AND expires_at > ?
                    """,
                    (session_id, user_id, now),
                ).fetchone()
                if session is None:
                    connection.rollback()
                    return False
                result = connection.execute(
                    """
                    UPDATE wallet_authorization_nonces SET used_at = ?
                    WHERE nonce_hash = ? AND user_id = ?
                      AND wallet_address = ? AND chain_id = ?
                      AND intent_hash = ? AND expires_at = ?
                      AND session_id = ?
                      AND expires_at > ? AND used_at IS NULL
                    """,
                    (
                        now, nonce_hash, user_id, wallet_address, chain_id,
                        intent_hash, expires_at, session_id, now
                    ),
                )
                connection.commit()
                return result.rowcount == 1
            except Exception:
                connection.rollback()
                raise

    def consume_wallet_authorization_and_approval(
        self,
        nonce_hash,
        user_id,
        session_id,
        wallet_address,
        chain_id,
        intent_hash,
        expires_at,
        now,
        approval_id=None,
        approval_transaction_json=None,
        approval_fingerprint=None,
    ):
        """Atomically validate session, consume nonce and optional approval."""
        if type(session_id) is not int or session_id <= 0:
            return {"consumed": False, "reason": "Authorization session is invalid or expired"}

        with closing(self._connect()) as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")

                session_row = connection.execute(
                    """
                    SELECT 1 FROM user_sessions
                    WHERE id = ? AND user_id = ?
                      AND revoked_at IS NULL AND expires_at > ?
                    """,
                    (session_id, user_id, now),
                ).fetchone()
                if session_row is None:
                    connection.rollback()
                    return {"consumed": False, "reason": "Authorization session is invalid or expired"}

                nonce_row = connection.execute(
                    """
                    SELECT 1 FROM wallet_authorization_nonces
                    WHERE nonce_hash = ?
                      AND user_id = ?
                      AND session_id = ?
                      AND wallet_address = ?
                      AND chain_id = ?
                      AND intent_hash = ?
                      AND expires_at = ?
                      AND expires_at > ?
                      AND used_at IS NULL
                    """,
                    (
                        nonce_hash, user_id, session_id, wallet_address,
                        chain_id, intent_hash, expires_at, now
                    ),
                ).fetchone()
                if nonce_row is None:
                    connection.rollback()
                    return {"consumed": False, "reason": "Authorization nonce is invalid, expired, mismatched, or already used"}

                if approval_id is not None:
                    approval_row = connection.execute(
                        """
                        SELECT status, expires_at, transaction_json, fingerprint
                        FROM pending_approvals
                        WHERE approval_id = ? AND owner_user_id = ?
                        """,
                        (approval_id, user_id),
                    ).fetchone()
                    if approval_row is None:
                        connection.rollback()
                        return {"consumed": False, "reason": "Approval request not found"}
                    status, approval_expires, stored_json, stored_fingerprint = approval_row
                    if status != "APPROVED":
                        connection.rollback()
                        return {"consumed": False, "reason": "Approval is not available for use"}
                    if approval_expires <= now:
                        connection.rollback()
                        return {"consumed": False, "reason": "Approval has expired"}
                    if (
                        approval_transaction_json != stored_json
                        or approval_fingerprint != stored_fingerprint
                    ):
                        connection.rollback()
                        return {"consumed": False, "reason": "Transaction was modified. Execution refused."}

                    approval_update = connection.execute(
                        """
                        UPDATE pending_approvals
                        SET status = 'CONSUMED', consumed_at = ?
                        WHERE approval_id = ? AND owner_user_id = ?
                          AND status = 'APPROVED' AND expires_at > ?
                        """,
                        (now, approval_id, user_id, now),
                    )
                    if approval_update.rowcount != 1:
                        connection.rollback()
                        return {"consumed": False, "reason": "Approval expired or has already been used"}

                nonce_update = connection.execute(
                    """
                    UPDATE wallet_authorization_nonces
                    SET used_at = ?
                    WHERE nonce_hash = ? AND user_id = ?
                      AND session_id = ?
                      AND wallet_address = ? AND chain_id = ?
                      AND intent_hash = ? AND expires_at = ?
                      AND expires_at > ? AND used_at IS NULL
                    """,
                    (
                        now, nonce_hash, user_id, session_id, wallet_address,
                        chain_id, intent_hash, expires_at, now
                    ),
                )
                if nonce_update.rowcount != 1:
                    connection.rollback()
                    return {"consumed": False, "reason": "Authorization nonce is invalid, expired, mismatched, or already used"}

                connection.commit()
                return {"consumed": True, "reason": "Authorization and approval consumed atomically"}
            except Exception:
                connection.rollback()
                raise

    def get_transaction_history(self, limit=50):

        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("Limit must be an integer between 1 and 200")

        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT id, transaction_id, processed_at
                FROM processed_transactions
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,)
            ).fetchall()

        return [
            {
                "id": row[0],
                "transaction_id": row[1],
                "processed_at": row[2]
            }
            for row in rows
        ]
    def get_approval(self, approval_id, owner_user_id=None):

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT *
                FROM pending_approvals
                WHERE approval_id = ?
                  AND (? IS NULL OR owner_user_id = ?)
                """,
                (approval_id, owner_user_id, owner_user_id)
            ).fetchone()

        if row is None:
            return None

        columns = [
            "approval_id",
            "transaction_id",
            "transaction_json",
            "fingerprint",
            "status",
            "created_at",
            "expires_at",
            "approved_at",
            "consumed_at",
            "owner_user_id"
        ]

        return dict(zip(columns, row))

    def approve_pending_approval(
        self, approval_id, current_time, owner_user_id=None
    ):

        with closing(self._connect()) as connection:
            with connection:

                result = connection.execute(
                    """
                    UPDATE pending_approvals
                    SET status = 'APPROVED',
                        approved_at = ?
                    WHERE approval_id = ?
                      AND status = 'PENDING'
                      AND expires_at > ?
                      AND (? IS NULL OR owner_user_id = ?)
                    """,
                    (
                        current_time,
                        approval_id,
                        current_time,
                        owner_user_id,
                        owner_user_id
                    )
                )

                if result.rowcount == 1:
                    return True

                connection.execute(
                    """
                    UPDATE pending_approvals
                    SET status = 'EXPIRED'
                    WHERE approval_id = ?
                      AND status = 'PENDING'
                      AND expires_at <= ?
                      AND (? IS NULL OR owner_user_id = ?)
                    """,
                    (
                        approval_id,
                        current_time,
                        owner_user_id,
                        owner_user_id
                    )
                )

                return False

    def consume_approved_approval(
        self, approval_id, current_time, owner_user_id=None
    ):

        with closing(self._connect()) as connection:
            with connection:

                result = connection.execute(
                    """
                    UPDATE pending_approvals
                    SET status = 'CONSUMED',
                        consumed_at = ?
                    WHERE approval_id = ?
                      AND status = 'APPROVED'
                      AND expires_at > ?
                      AND (? IS NULL OR owner_user_id = ?)
                    """,
                    (
                        current_time,
                        approval_id,
                        current_time,
                        owner_user_id,
                        owner_user_id
                    )
                )

                if result.rowcount == 1:
                    return True

                connection.execute(
                    """
                    UPDATE pending_approvals
                    SET status = 'EXPIRED'
                    WHERE approval_id = ?
                      AND status = 'APPROVED'
                      AND expires_at <= ?
                      AND (? IS NULL OR owner_user_id = ?)
                    """,
                    (
                        approval_id,
                        current_time,
                        owner_user_id,
                        owner_user_id
                    )
                )

                return False
    def get_approvals(
        self, status=None, limit=50, owner_user_id=None
    ):

        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("Limit must be an integer between 1 and 200")

        valid_statuses = {
            "PENDING",
            "APPROVED",
            "CONSUMED",
            "EXPIRED"
        }

        if status is not None:
            if not isinstance(status, str):
                raise ValueError("Invalid approval status")

            status = status.strip().upper()

            if status not in valid_statuses:
                raise ValueError("Invalid approval status")

        query = """
            SELECT
                approval_id,
                transaction_id,
                status,
                created_at,
                expires_at,
                approved_at,
                consumed_at
            FROM pending_approvals
        """

        parameters = []
        conditions = []

        if status is not None:
            conditions.append("status = ?")
            parameters.append(status)

        if owner_user_id is not None:
            if type(owner_user_id) is not int or owner_user_id <= 0:
                raise ValueError("Invalid owner user ID")
            conditions.append("owner_user_id = ?")
            parameters.append(owner_user_id)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY created_at DESC LIMIT ?"
        parameters.append(limit)

        with closing(self._connect()) as connection:
            rows = connection.execute(
                query,
                parameters
            ).fetchall()

        columns = [
            "approval_id",
            "transaction_id",
            "status",
            "created_at",
            "expires_at",
            "approved_at",
            "consumed_at"
        ]

        return [
            dict(zip(columns, row))
            for row in rows
        ]
    # ==========================================
    # TRANSACTION ASSESSMENT HISTORY
    # ==========================================

    def _ensure_assessments_table(self, connection):

        connection.execute("""
            CREATE TABLE IF NOT EXISTS transaction_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                transaction_id TEXT NOT NULL,
                network TEXT NOT NULL,
                amount REAL NOT NULL,
                recipient_address TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                decision TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                execution_status TEXT NOT NULL DEFAULT 'NOT_EXECUTED',
                assessed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                owner_user_id INTEGER
            )
        """)

        # Additive migration: preserve all existing assessments as unowned.
        columns = {
            row[1] for row in connection.execute(
                "PRAGMA table_info(transaction_assessments)"
            ).fetchall()
        }
        if "owner_user_id" not in columns:
            connection.execute(
                "ALTER TABLE transaction_assessments ADD COLUMN owner_user_id INTEGER"
            )

        evidence_columns = {
            "evidence_id": "TEXT",
            "chain_id": "INTEGER",
            "transaction_hash": "TEXT",
            "blocking_reason": "TEXT",
        }

        for column_name, column_type in evidence_columns.items():
            if column_name not in columns:
                connection.execute(
                    f"ALTER TABLE transaction_assessments "
                    f"ADD COLUMN {column_name} {column_type}"
                )

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_assessment_transaction
            ON transaction_assessments(transaction_id)
        """)

    def record_transaction_assessment(
        self,
        transaction,
        security_report,
        execution_status="NOT_EXECUTED",
        owner_user_id=None,
        chain_id=None,
        transaction_hash=None
    ):

        import json

        if owner_user_id is not None and (
            type(owner_user_id) is not int or owner_user_id <= 0
        ):
            raise ValueError("Invalid assessment owner")

        if not isinstance(transaction, dict):
            raise ValueError("Transaction must be a dictionary")

        if not isinstance(security_report, dict):
            raise ValueError("Security report must be a dictionary")

        transaction_id = self._validate_transaction_id(
            transaction.get("transaction_id")
        )

        network = transaction.get("network", "")

        if not isinstance(network, str) or not network.strip():
            raise ValueError("Valid network is required")

        amount = transaction.get("amount")

        if isinstance(amount, bool) or not isinstance(amount, (int, float)):
            raise ValueError("Valid transaction amount is required")

        risk_score = security_report.get("risk_score")
        decision = security_report.get("decision")
        reasons = security_report.get("reasons", [])

        if type(risk_score) is not int or not 0 <= risk_score <= 100:
            raise ValueError("Invalid risk score")

        if decision not in (
            "ALLOW",
            "BLOCK",
            "REQUIRE_CONFIRMATION"
        ):
            raise ValueError("Invalid security decision")

        if not isinstance(reasons, list):
            raise ValueError("Invalid security reasons")

        if execution_status not in (
            "NOT_EXECUTED",
            "AWAITING_CONFIRMATION",
            "APPROVAL_REQUIRED",
            "EXECUTED",
            "BLOCKED",
            "FAILED",

            "APPROVAL_REJECTED"
        ):
            raise ValueError("Invalid execution status")

        recipient = transaction.get("recipient_address", "")

        if not isinstance(recipient, str):
            raise ValueError("Invalid recipient address")

        import re
        import uuid

        if chain_id is not None and (
            type(chain_id) is not int or chain_id <= 0
        ):
            raise ValueError("Invalid chain ID")

        if transaction_hash is not None:
            if not isinstance(transaction_hash, str):
                raise ValueError("Invalid transaction hash")
            transaction_hash = transaction_hash.strip()
            is_evm_hash = bool(
                re.fullmatch(r"0x[a-fA-F0-9]{64}", transaction_hash)
            )
            is_near_hash = bool(
                re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,64}", transaction_hash)
            )
            if not (is_evm_hash or is_near_hash):
                raise ValueError("Unsupported transaction hash format")

        is_blocked = (
            decision == "BLOCK"
            or execution_status in ("BLOCKED", "APPROVAL_REJECTED")
        )

        evidence_id = (
            "AG-EVD-" + uuid.uuid4().hex[:16].upper()
            if is_blocked else None
        )

        blocking_reason = None
        if is_blocked:
            blocking_reason = (
                str(reasons[0])[:500]
                if reasons else "Transaction blocked by security policy"
            )

        with closing(self._connect()) as connection:
            with connection:

                self._ensure_assessments_table(connection)


                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_assessment_owner
                    ON transaction_assessments(owner_user_id, id)
                """)

                connection.execute("""
                    INSERT INTO transaction_assessments (
                        transaction_id,
                        network,
                        amount,
                        recipient_address,
                        risk_score,
                        decision,
                        reasons_json,
                        execution_status,
                        owner_user_id,
                        evidence_id,
                        chain_id,
                        transaction_hash,
                        blocking_reason
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    transaction_id,
                    network.strip().lower(),
                    amount,
                    recipient,
                    risk_score,
                    decision,
                    json.dumps(reasons),
                    execution_status,
                    owner_user_id,
                    evidence_id,
                    chain_id,
                    transaction_hash,
                    blocking_reason
                ))

    def get_assessment_history(self, owner_user_id, limit=50):

        import json

        if type(owner_user_id) is not int or owner_user_id <= 0:
            raise ValueError("A valid assessment owner is required")

        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("Limit must be between 1 and 200")

        with closing(self._connect()) as connection:

            self._ensure_assessments_table(connection)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_assessment_owner
                ON transaction_assessments(owner_user_id, id)
            """)

            rows = connection.execute("""
                SELECT
                    id,
                    transaction_id,
                    network,
                    amount,
                    recipient_address,
                    risk_score,
                    decision,
                    reasons_json,
                    execution_status,
                    assessed_at,
                    evidence_id,
                    chain_id,
                    transaction_hash,
                    blocking_reason
                FROM transaction_assessments
                WHERE owner_user_id = ?
                ORDER BY id DESC
                LIMIT ?
            """, (owner_user_id, limit)).fetchall()

        columns = [
            "id",
            "transaction_id",
            "network",
            "amount",
            "recipient_address",
            "risk_score",
            "decision",
            "reasons_json",
            "execution_status",
            "assessed_at",
            "evidence_id",
            "chain_id",
            "transaction_hash",
            "blocking_reason"
        ]

        history = []

        for row in rows:
            record = dict(zip(columns, row))
            record["reasons"] = json.loads(
                record.pop("reasons_json")
            )
            history.append(record)

        return history


    # ==========================================
    # PERSONAL USER ACCOUNT STORAGE
    # ==========================================

    def create_user(
        self,
        email,
        password_hash,
        password_salt,
        created_at
    ):
        import re

        if not isinstance(email, str):
            raise ValueError("Valid email address is required")

        email = email.strip().lower()

        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise ValueError("Invalid email address")

        if not isinstance(password_hash, str) or not password_hash:
            raise ValueError("Password hash is required")

        if not isinstance(password_salt, str) or not password_salt:
            raise ValueError("Password salt is required")

        if type(created_at) is not int or created_at <= 0:
            raise ValueError("Invalid account creation time")

        with closing(self._connect()) as connection:
            with connection:
                try:
                    cursor = connection.execute(
                        """
                        INSERT INTO users (
                            email,
                            password_hash,
                            password_salt,
                            created_at,
                            updated_at
                        )
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            email,
                            password_hash,
                            password_salt,
                            created_at,
                            created_at
                        )
                    )
                except sqlite3.IntegrityError:
                    raise ValueError("An account with this email already exists")

                return cursor.lastrowid

    def get_user_by_email(self, email):

        if not isinstance(email, str) or not email.strip():
            raise ValueError("Valid email address is required")

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT
                    id,
                    email,
                    password_hash,
                    password_salt,
                    approval_key_hash,
                    email_verified,
                    created_at,
                    updated_at
                FROM users
                WHERE email = ?
                """,
                (email.strip().lower(),)
            ).fetchone()

        if row is None:
            return None

        columns = [
            "id",
            "email",
            "password_hash",
            "password_salt",
            "approval_key_hash",
            "email_verified",
            "created_at",
            "updated_at"
        ]

        return dict(zip(columns, row))

    def get_user_by_id(self, user_id):

        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT
                    id,
                    email,
                    approval_key_hash,
                    email_verified,
                    created_at,
                    updated_at
                FROM users
                WHERE id = ?
                """,
                (user_id,)
            ).fetchone()

        if row is None:
            return None

        columns = [
            "id",
            "email",
            "approval_key_hash",
            "email_verified",
            "created_at",
            "updated_at"
        ]

        return dict(zip(columns, row))

    def get_organization_details(self, organization_id):
        if isinstance(organization_id, bool) or not isinstance(organization_id, int) or organization_id <= 0:
            raise ValueError("organization_id must be a positive integer")

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT id, name, status, created_at, updated_at
                FROM organizations
                WHERE id = ?
                """,
                (organization_id,)
            ).fetchone()

        if row is None:
            return None

        return {
            "id": row[0],
            "name": row[1],
            "status": row[2],
            "created_at": row[3],
            "updated_at": row[4]
        }

    def get_organization_members(self, organization_id):
        if isinstance(organization_id, bool) or not isinstance(organization_id, int) or organization_id <= 0:
            raise ValueError("organization_id must be a positive integer")

        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT
                    m.user_id,
                    u.email,
                    m.role,
                    m.status,
                    m.joined_at
                FROM organization_members AS m
                JOIN users AS u ON u.id = m.user_id
                WHERE m.organization_id = ?
                  AND m.status IN ('ACTIVE', 'SUSPENDED')
                ORDER BY
                    CASE m.role
                        WHEN 'OWNER' THEN 1
                        WHEN 'ADMINISTRATOR' THEN 2
                        WHEN 'SECURITY_OFFICER' THEN 3
                        WHEN 'DEVELOPER' THEN 4
                        WHEN 'VIEWER' THEN 5
                    END,
                    m.joined_at ASC,
                    m.user_id ASC
                """,
                (organization_id,)
            ).fetchall()

        return [
            {
                "user_id": row[0],
                "email": row[1],
                "role": row[2],
                "status": row[3],
                "joined_at": row[4]
            }
            for row in rows
        ]

    def get_organization_member_access(self, organization_id, user_id):
        if type(organization_id) is not int or organization_id <= 0:
            raise ValueError("Invalid organization ID")

        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT
                    o.id AS organization_id,
                    o.status AS organization_status,
                    m.user_id,
                    m.role,
                    m.status AS membership_status
                FROM organizations o
                LEFT JOIN organization_members m
                    ON m.organization_id = o.id
                    AND m.user_id = ?
                WHERE o.id = ?
                """,
                (user_id, organization_id)
            ).fetchone()

        if row is None:
            return None

        return {
            "organization_id": row[0],
            "organization_status": row[1],
            "user_id": row[2],
            "role": row[3],
            "membership_status": row[4],
        }

    def create_organization(self, user_id, name, created_at):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if not isinstance(name, str):
            raise ValueError("Organization name must be text")

        name = name.strip()

        if not 2 <= len(name) <= 120:
            raise ValueError("Organization name must be 2-120 characters")

        if type(created_at) is not int or created_at <= 0:
            raise ValueError("Invalid organization creation time")

        with closing(self._connect()) as connection:
            with connection:
                user = connection.execute(
                    "SELECT id FROM users WHERE id = ?",
                    (user_id,)
                ).fetchone()

                if user is None:
                    raise ValueError("Organization creator does not exist")

                cursor = connection.execute(
                    """
                    INSERT INTO organizations (
                        name, created_by, status, created_at, updated_at
                    )
                    VALUES (?, ?, 'ACTIVE', ?, ?)
                    """,
                    (name, user_id, created_at, created_at)
                )

                organization_id = cursor.lastrowid

                connection.execute(
                    """
                    INSERT INTO organization_members (
                        organization_id, user_id, role, status, joined_at
                    )
                    VALUES (?, ?, 'OWNER', 'ACTIVE', ?)
                    """,
                    (organization_id, user_id, created_at)
                )

                return organization_id
    def get_user_organizations(self, user_id):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT
                    o.id AS organization_id,
                    o.name,
                    o.status,
                    o.created_at,
                    o.updated_at,
                    m.role,
                    m.joined_at
                FROM organizations o
                INNER JOIN organization_members m
                    ON m.organization_id = o.id
                WHERE m.user_id = ?
                    AND m.status = 'ACTIVE'
                    AND o.status = 'ACTIVE'
                ORDER BY o.created_at DESC, o.id DESC
                """,
                (user_id,)
            ).fetchall()

        return [
            {
                "organization_id": row[0],
                "name": row[1],
                "status": row[2],
                "created_at": row[3],
                "updated_at": row[4],
                "role": row[5],
                "joined_at": row[6],
            }
            for row in rows
        ]

    def add_organization_member(
        self,
        organization_id,
        actor_user_id,
        member_user_id,
        role,
        joined_at
    ):
        for value, label in (
            (organization_id, "Organization ID"),
            (actor_user_id, "Actor user ID"),
            (member_user_id, "Member user ID")
        ):
            if type(value) is not int or value <= 0:
                raise ValueError(f"Invalid {label}")

        allowed_roles = {
            "ADMINISTRATOR",
            "SECURITY_OFFICER",
            "DEVELOPER",
            "VIEWER"
        }

        if not isinstance(role, str):
            raise ValueError("Invalid organization role")

        role = role.strip().upper()

        if role not in allowed_roles:
            raise ValueError("Role cannot be assigned")

        if type(joined_at) is not int or joined_at <= 0:
            raise ValueError("Invalid membership timestamp")

        with closing(self._connect()) as connection:
            with connection:
                organization = connection.execute(
                    """
                    SELECT status
                    FROM organizations
                    WHERE id = ?
                    """,
                    (organization_id,)
                ).fetchone()

                if organization is None:
                    raise ValueError("Organization does not exist")

                if organization[0] != "ACTIVE":
                    raise ValueError("Organization is not active")

                actor = connection.execute(
                    """
                    SELECT role, status
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, actor_user_id)
                ).fetchone()

                if actor is None or actor[1] != "ACTIVE":
                    raise ValueError("Actor is not an active organization member")

                if actor[0] == "OWNER":
                    pass
                elif actor[0] == "ADMINISTRATOR":
                    if role not in {"DEVELOPER", "VIEWER"}:
                        raise ValueError(
                            "Administrators can only add developers or viewers"
                        )
                else:
                    raise ValueError(
                        "Insufficient organization permissions"
                    )

                member = connection.execute(
                    "SELECT id FROM users WHERE id = ?",
                    (member_user_id,)
                ).fetchone()

                if member is None:
                    raise ValueError("Target user does not exist")

                existing = connection.execute(
                    """
                    SELECT id
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, member_user_id)
                ).fetchone()

                if existing is not None:
                    raise ValueError("User is already an organization member")

                cursor = connection.execute(
                    """
                    INSERT INTO organization_members (
                        organization_id,
                        user_id,
                        role,
                        status,
                        joined_at
                    )
                    VALUES (?, ?, ?, 'ACTIVE', ?)
                    """,
                    (
                        organization_id,
                        member_user_id,
                        role,
                        joined_at
                    )
                )

                return cursor.lastrowid
    def suspend_organization_member(
        self,
        organization_id,
        actor_user_id,
        member_user_id,
        suspended_at
    ):
        for value, label in (
            (organization_id, "Organization ID"),
            (actor_user_id, "Actor user ID"),
            (member_user_id, "Member user ID"),
            (suspended_at, "Suspension timestamp")
        ):
            if type(value) is not int or value <= 0:
                raise ValueError(f"Invalid {label}")

        if actor_user_id == member_user_id:
            raise ValueError("Members cannot suspend themselves")

        with closing(self._connect()) as connection:
            with connection:
                organization = connection.execute(
                    """
                    SELECT status
                    FROM organizations
                    WHERE id = ?
                    """,
                    (organization_id,)
                ).fetchone()

                if organization is None or organization[0] != "ACTIVE":
                    raise ValueError("Organization is not active")

                actor = connection.execute(
                    """
                    SELECT role, status
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, actor_user_id)
                ).fetchone()

                if actor is None or actor[1] != "ACTIVE":
                    raise ValueError("Actor is not an active organization member")

                target = connection.execute(
                    """
                    SELECT role, status
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, member_user_id)
                ).fetchone()

                if target is None:
                    raise ValueError("Target membership does not exist")

                if target[0] == "OWNER":
                    raise ValueError("Organization owner cannot be suspended")

                if target[1] != "ACTIVE":
                    raise ValueError("Target member is not active")

                if actor[0] == "OWNER":
                    pass
                elif actor[0] == "ADMINISTRATOR":
                    if target[0] not in {"DEVELOPER", "VIEWER"}:
                        raise ValueError(
                            "Administrators can only suspend developers or viewers"
                        )
                else:
                    raise ValueError("Insufficient suspension permissions")

                updated = connection.execute(
                    """
                    UPDATE organization_members
                    SET status = 'SUSPENDED'
                    WHERE organization_id = ?
                      AND user_id = ?
                      AND status = 'ACTIVE'
                      AND role != 'OWNER'
                    """,
                    (organization_id, member_user_id)
                )

                if updated.rowcount != 1:
                    raise ValueError("Membership could not be suspended")

                return {
                    "organization_id": organization_id,
                    "user_id": member_user_id,
                    "status": "SUSPENDED"
                }
    def restore_organization_member(
        self,
        organization_id,
        actor_user_id,
        member_user_id,
        restored_at
    ):
        for value, label in (
            (organization_id, "Organization ID"),
            (actor_user_id, "Actor user ID"),
            (member_user_id, "Member user ID"),
            (restored_at, "Restoration timestamp")
        ):
            if type(value) is not int or value <= 0:
                raise ValueError(f"Invalid {label}")

        if actor_user_id == member_user_id:
            raise ValueError("Members cannot restore themselves")

        with closing(self._connect()) as connection:
            with connection:
                organization = connection.execute(
                    """
                    SELECT status
                    FROM organizations
                    WHERE id = ?
                    """,
                    (organization_id,)
                ).fetchone()

                if organization is None or organization[0] != "ACTIVE":
                    raise ValueError("Organization is not active")

                actor = connection.execute(
                    """
                    SELECT role, status
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, actor_user_id)
                ).fetchone()

                if actor is None or actor[1] != "ACTIVE":
                    raise ValueError("Actor is not an active organization member")

                target = connection.execute(
                    """
                    SELECT role, status
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, member_user_id)
                ).fetchone()

                if target is None:
                    raise ValueError("Target membership does not exist")

                if target[0] == "OWNER":
                    raise ValueError("Owner restoration is not permitted")

                if target[1] != "SUSPENDED":
                    raise ValueError("Target member is not suspended")

                if actor[0] == "OWNER":
                    pass
                elif actor[0] == "ADMINISTRATOR":
                    if target[0] not in {"DEVELOPER", "VIEWER"}:
                        raise ValueError(
                            "Administrators can only restore developers or viewers"
                        )
                else:
                    raise ValueError("Insufficient restoration permissions")

                updated = connection.execute(
                    """
                    UPDATE organization_members
                    SET status = 'ACTIVE'
                    WHERE organization_id = ?
                      AND user_id = ?
                      AND status = 'SUSPENDED'
                      AND role != 'OWNER'
                    """,
                    (organization_id, member_user_id)
                )

                if updated.rowcount != 1:
                    raise ValueError("Membership could not be restored")

                return {
                    "organization_id": organization_id,
                    "user_id": member_user_id,
                    "role": target[0],
                    "status": "ACTIVE"
                }
    def remove_organization_member(
        self,
        organization_id,
        actor_user_id,
        member_user_id,
        removed_at
    ):
        for value, label in (
            (organization_id, "Organization ID"),
            (actor_user_id, "Actor user ID"),
            (member_user_id, "Member user ID"),
            (removed_at, "Removal timestamp")
        ):
            if type(value) is not int or value <= 0:
                raise ValueError(f"Invalid {label}")

        if actor_user_id == member_user_id:
            raise ValueError("Members cannot remove themselves")

        with closing(self._connect()) as connection:
            with connection:
                organization = connection.execute(
                    """
                    SELECT status
                    FROM organizations
                    WHERE id = ?
                    """,
                    (organization_id,)
                ).fetchone()

                if organization is None or organization[0] != "ACTIVE":
                    raise ValueError("Organization is not active")

                actor = connection.execute(
                    """
                    SELECT role, status
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, actor_user_id)
                ).fetchone()

                if actor is None or actor[1] != "ACTIVE":
                    raise ValueError("Actor is not an active organization member")

                target = connection.execute(
                    """
                    SELECT role, status
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, member_user_id)
                ).fetchone()

                if target is None:
                    raise ValueError("Target membership does not exist")

                if target[0] == "OWNER":
                    raise ValueError("Organization owner cannot be removed")

                if target[1] != "ACTIVE":
                    raise ValueError("Target member is not active")

                if actor[0] == "OWNER":
                    pass
                elif actor[0] == "ADMINISTRATOR":
                    if target[0] not in {"DEVELOPER", "VIEWER"}:
                        raise ValueError(
                            "Administrators can only remove developers or viewers"
                        )
                else:
                    raise ValueError("Insufficient member removal permissions")

                updated = connection.execute(
                    """
                    UPDATE organization_members
                    SET status = 'REMOVED'
                    WHERE organization_id = ?
                      AND user_id = ?
                      AND status = 'ACTIVE'
                      AND role != 'OWNER'
                    """,
                    (organization_id, member_user_id)
                )

                if updated.rowcount != 1:
                    raise ValueError("Membership could not be removed")

                return {
                    "organization_id": organization_id,
                    "user_id": member_user_id,
                    "status": "REMOVED"
                }
    def create_organization_invitation(
        self,
        organization_id,
        actor_user_id,
        email,
        role,
        created_at,
        expires_in_seconds=604800
    ):
        import re

        if type(organization_id) is not int or organization_id <= 0:
            raise ValueError("Invalid organization ID")

        if type(actor_user_id) is not int or actor_user_id <= 0:
            raise ValueError("Invalid inviter user ID")

        if not isinstance(email, str):
            raise ValueError("Valid invitation email is required")

        email = email.strip().lower()

        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise ValueError("Invalid invitation email")

        if not isinstance(role, str):
            raise ValueError("Invalid invitation role")

        role = role.strip().upper()

        allowed_roles = {
            "ADMINISTRATOR",
            "SECURITY_OFFICER",
            "DEVELOPER",
            "VIEWER"
        }

        if role not in allowed_roles:
            raise ValueError("Invalid invitation role")

        if type(created_at) is not int or created_at <= 0:
            raise ValueError("Invalid invitation creation time")

        if (
            type(expires_in_seconds) is not int
            or not 60 <= expires_in_seconds <= 2592000
        ):
            raise ValueError("Invitation expiry must be between 60 seconds and 30 days")

        expires_at = created_at + expires_in_seconds

        with closing(self._connect()) as connection:
            with connection:
                organization = connection.execute(
                    """
                    SELECT status
                    FROM organizations
                    WHERE id = ?
                    """,
                    (organization_id,)
                ).fetchone()

                if organization is None:
                    raise ValueError("Organization does not exist")

                if organization[0] != "ACTIVE":
                    raise ValueError("Organization is not active")

                actor = connection.execute(
                    """
                    SELECT role, status
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, actor_user_id)
                ).fetchone()

                if actor is None or actor[1] != "ACTIVE":
                    raise ValueError("Inviter is not an active organization member")

                if actor[0] == "OWNER":
                    pass
                elif actor[0] == "ADMINISTRATOR":
                    if role not in {"DEVELOPER", "VIEWER"}:
                        raise ValueError(
                            "Administrators can only invite developers or viewers"
                        )
                else:
                    raise ValueError("Insufficient invitation permissions")

                existing_member = connection.execute(
                    """
                    SELECT m.id
                    FROM organization_members AS m
                    JOIN users AS u ON u.id = m.user_id
                    WHERE m.organization_id = ?
                      AND u.email = ?
                      AND m.status = 'ACTIVE'
                    """,
                    (organization_id, email)
                ).fetchone()

                if existing_member is not None:
                    raise ValueError("User is already an active organization member")

                pending = connection.execute(
                    """
                    SELECT id
                    FROM organization_invitations
                    WHERE organization_id = ?
                      AND email = ?
                      AND status = 'PENDING'
                      AND expires_at > ?
                    """,
                    (organization_id, email, created_at)
                ).fetchone()

                if pending is not None:
                    raise ValueError("A pending invitation already exists")

                raw_token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(
                    raw_token.encode("utf-8")
                ).hexdigest()

                cursor = connection.execute(
                    """
                    INSERT INTO organization_invitations (
                        organization_id,
                        email,
                        role,
                        token_hash,
                        invited_by,
                        status,
                        created_at,
                        expires_at
                    )
                    VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?)
                    """,
                    (
                        organization_id,
                        email,
                        role,
                        token_hash,
                        actor_user_id,
                        created_at,
                        expires_at
                    )
                )

                return {
                    "invitation_id": cursor.lastrowid,
                    "token": raw_token,
                    "email": email,
                    "role": role,
                    "expires_at": expires_at
                }
    def accept_organization_invitation(
        self,
        user_id,
        token,
        accepted_at
    ):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if not isinstance(token, str) or not 20 <= len(token) <= 200:
            raise ValueError("Invalid invitation token")

        if type(accepted_at) is not int or accepted_at <= 0:
            raise ValueError("Invalid acceptance time")

        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

        with closing(self._connect()) as connection:
            with connection:
                invitation = connection.execute(
                    """
                    SELECT
                        id,
                        organization_id,
                        email,
                        role,
                        status,
                        expires_at
                    FROM organization_invitations
                    WHERE token_hash = ?
                    """,
                    (token_hash,)
                ).fetchone()

                if invitation is None:
                    raise ValueError("Invalid invitation")

                (
                    invitation_id,
                    organization_id,
                    invited_email,
                    invited_role,
                    invitation_status,
                    expires_at
                ) = invitation

                if invitation_status != "PENDING":
                    raise ValueError("Invitation is no longer available")

                if accepted_at >= expires_at:
                    raise ValueError("Invitation has expired")

                user = connection.execute(
                    """
                    SELECT email, email_verified
                    FROM users
                    WHERE id = ?
                    """,
                    (user_id,)
                ).fetchone()

                if user is None:
                    raise ValueError("User does not exist")

                user_email, email_verified = user

                if not email_verified:
                    raise ValueError("Account email must be verified")

                if user_email.strip().lower() != invited_email:
                    raise ValueError("Account email does not match invitation")

                organization = connection.execute(
                    """
                    SELECT status
                    FROM organizations
                    WHERE id = ?
                    """,
                    (organization_id,)
                ).fetchone()

                if organization is None or organization[0] != "ACTIVE":
                    raise ValueError("Organization is not active")

                existing_member = connection.execute(
                    """
                    SELECT id
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, user_id)
                ).fetchone()

                if existing_member is not None:
                    raise ValueError("User already has a membership record")

                updated = connection.execute(
                    """
                    UPDATE organization_invitations
                    SET
                        status = 'ACCEPTED',
                        accepted_at = ?,
                        accepted_by_user_id = ?
                    WHERE id = ?
                      AND status = 'PENDING'
                      AND expires_at > ?
                    """,
                    (
                        accepted_at,
                        user_id,
                        invitation_id,
                        accepted_at
                    )
                )

                if updated.rowcount != 1:
                    raise ValueError("Invitation is no longer available")

                connection.execute(
                    """
                    INSERT INTO organization_members (
                        organization_id,
                        user_id,
                        role,
                        status,
                        joined_at
                    )
                    VALUES (?, ?, ?, 'ACTIVE', ?)
                    """,
                    (
                        organization_id,
                        user_id,
                        invited_role,
                        accepted_at
                    )
                )

                return {
                    "organization_id": organization_id,
                    "user_id": user_id,
                    "role": invited_role,
                    "status": "ACTIVE"
                }
    def revoke_organization_invitation(
        self,
        organization_id,
        actor_user_id,
        invitation_id,
        revoked_at
    ):
        for value, label in [
            (organization_id, "organization ID"),
            (actor_user_id, "actor user ID"),
            (invitation_id, "invitation ID"),
            (revoked_at, "revocation time")
        ]:
            if type(value) is not int or value <= 0:
                raise ValueError(f"Invalid {label}")

        with closing(self._connect()) as connection:
            with connection:
                actor = connection.execute(
                    """
                    SELECT role, status
                    FROM organization_members
                    WHERE organization_id = ? AND user_id = ?
                    """,
                    (organization_id, actor_user_id)
                ).fetchone()

                if actor is None or actor[1] != "ACTIVE":
                    raise ValueError("Actor is not an active organization member")

                invitation = connection.execute(
                    """
                    SELECT role, status, expires_at
                    FROM organization_invitations
                    WHERE id = ? AND organization_id = ?
                    """,
                    (invitation_id, organization_id)
                ).fetchone()

                if invitation is None:
                    raise ValueError("Invitation does not exist")

                invited_role, status, expires_at = invitation

                if status != "PENDING":
                    raise ValueError("Invitation is no longer pending")

                if revoked_at >= expires_at:
                    raise ValueError("Expired invitations cannot be revoked")

                actor_role = actor[0]

                if actor_role == "OWNER":
                    pass
                elif actor_role == "ADMINISTRATOR":
                    if invited_role not in {"DEVELOPER", "VIEWER"}:
                        raise ValueError(
                            "Administrators can only revoke developer or viewer invitations"
                        )
                else:
                    raise ValueError("Insufficient invitation revocation permissions")

                updated = connection.execute(
                    """
                    UPDATE organization_invitations
                    SET status = 'REVOKED'
                    WHERE id = ?
                      AND organization_id = ?
                      AND status = 'PENDING'
                      AND expires_at > ?
                    """,
                    (invitation_id, organization_id, revoked_at)
                )

                if updated.rowcount != 1:
                    raise ValueError("Invitation is no longer available")

                return {
                    "invitation_id": invitation_id,
                    "status": "REVOKED"
                }
    def update_user_password(
        self,
        user_id,
        password_hash,
        password_salt,
        updated_at
    ):

        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if not isinstance(password_hash, str) or not password_hash:
            raise ValueError("Password hash is required")

        if not isinstance(password_salt, str) or not password_salt:
            raise ValueError("Password salt is required")

        with closing(self._connect()) as connection:
            with connection:
                result = connection.execute(
                    """
                    UPDATE users
                    SET password_hash = ?,
                        password_salt = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        password_hash,
                        password_salt,
                        updated_at,
                        user_id
                    )
                )

        return result.rowcount == 1

    def set_user_approval_key(
        self,
        user_id,
        approval_key_hash,
        updated_at
    ):

        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if (
            not isinstance(approval_key_hash, str)
            or not approval_key_hash
        ):
            raise ValueError("Approval Key hash is required")

        with closing(self._connect()) as connection:
            with connection:
                result = connection.execute(
                    """
                    UPDATE users
                    SET approval_key_hash = ?,
                        updated_at = ?
                    WHERE id = ?
                      AND email_verified = 1
                    """,
                    (
                        approval_key_hash,
                        updated_at,
                        user_id
                    )
                )

        return result.rowcount == 1

    def verify_user_email(self, user_id, updated_at):

        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        with closing(self._connect()) as connection:
            with connection:
                result = connection.execute(
                    """
                    UPDATE users
                    SET email_verified = 1,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (updated_at, user_id)
                )

        return result.rowcount == 1


    # ==========================================
    # USER SESSION MANAGEMENT
    # ==========================================

    def create_user_session(
        self, user_id, token_hash, created_at, expires_at
    ):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if not isinstance(token_hash, str) or not token_hash:
            raise ValueError("Session token hash is required")

        if type(created_at) is not int or type(expires_at) is not int:
            raise ValueError("Invalid session timestamps")

        if expires_at <= created_at:
            raise ValueError("Session expiry must be in the future")

        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO user_sessions (
                        user_id, token_hash, created_at, expires_at
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (user_id, token_hash, created_at, expires_at)
                )

        return cursor.lastrowid

    def get_valid_user_session(self, token_hash, current_time):
        if not isinstance(token_hash, str) or not token_hash:
            raise ValueError("Session token hash is required")

        if type(current_time) is not int:
            raise ValueError("Invalid current timestamp")

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT
                    id, user_id, token_hash, created_at, expires_at
                FROM user_sessions
                WHERE token_hash = ?
                  AND revoked_at IS NULL
                  AND expires_at > ?
                """,
                (token_hash, current_time)
            ).fetchone()

        if row is None:
            return None

        columns = [
            "id", "user_id", "token_hash", "created_at", "expires_at"
        ]
        return dict(zip(columns, row))

    def revoke_user_session(self, token_hash, revoked_at):
        if not isinstance(token_hash, str) or not token_hash:
            raise ValueError("Session token hash is required")

        if type(revoked_at) is not int:
            raise ValueError("Invalid revocation timestamp")

        with closing(self._connect()) as connection:
            with connection:
                session_row = connection.execute(
                    "SELECT id FROM user_sessions WHERE token_hash = ? AND revoked_at IS NULL",
                    (token_hash,),
                ).fetchone()
                if session_row is None:
                    return False
                session_id = session_row[0]
                result = connection.execute(
                    """
                    UPDATE user_sessions
                    SET revoked_at = ?
                    WHERE id = ? AND revoked_at IS NULL
                    """,
                    (revoked_at, session_id)
                )
                connection.execute(
                    """
                    UPDATE wallet_authorization_nonces
                    SET used_at = ?
                    WHERE session_id = ? AND used_at IS NULL
                    """,
                    (revoked_at, session_id),
                )

        return result.rowcount == 1

    def revoke_all_user_sessions(self, user_id, revoked_at):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if type(revoked_at) is not int:
            raise ValueError("Invalid revocation timestamp")

        with closing(self._connect()) as connection:
            with connection:
                session_ids = [
                    row[0] for row in connection.execute(
                        "SELECT id FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL",
                        (user_id,),
                    ).fetchall()
                ]
                result = connection.execute(
                    """
                    UPDATE user_sessions
                    SET revoked_at = ?
                    WHERE user_id = ?
                      AND revoked_at IS NULL
                    """,
                    (revoked_at, user_id)
                )
                if session_ids:
                    placeholders = ",".join("?" for _ in session_ids)
                    connection.execute(
                        f"""
                        UPDATE wallet_authorization_nonces
                        SET used_at = ?
                        WHERE session_id IN ({placeholders}) AND used_at IS NULL
                        """,
                        (revoked_at, *session_ids),
                    )

        return result.rowcount


    # ==========================================
    # EMAIL VERIFICATION AND RECOVERY TOKENS
    # ==========================================

    def create_account_token(
        self, user_id, token_hash, purpose, created_at, expires_at
    ):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if not isinstance(token_hash, str) or not token_hash:
            raise ValueError("Token hash is required")

        allowed_purposes = {
            "EMAIL_VERIFICATION",
            "APPROVAL_KEY_RECOVERY",
            "PASSWORD_RESET"
        }

        if purpose not in allowed_purposes:
            raise ValueError("Invalid account token purpose")

        if type(created_at) is not int or type(expires_at) is not int:
            raise ValueError("Invalid token timestamps")

        if expires_at <= created_at:
            raise ValueError("Token expiry must be in the future")

        with closing(self._connect()) as connection:
            with connection:
                user = connection.execute(
                    "SELECT id FROM users WHERE id = ?",
                    (user_id,)
                ).fetchone()

                if user is None:
                    raise ValueError("User account not found")

                connection.execute(
                    """
                    UPDATE account_tokens
                    SET used_at = ?
                    WHERE user_id = ?
                      AND purpose = ?
                      AND used_at IS NULL
                    """,
                    (created_at, user_id, purpose)
                )

                cursor = connection.execute(
                    """
                    INSERT INTO account_tokens (
                        user_id,
                        token_hash,
                        purpose,
                        created_at,
                        expires_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        token_hash,
                        purpose,
                        created_at,
                        expires_at
                    )
                )

        return cursor.lastrowid

    def get_valid_account_token(
        self, token_hash, purpose, current_time
    ):
        if not isinstance(token_hash, str) or not token_hash:
            raise ValueError("Token hash is required")

        if purpose not in {
            "EMAIL_VERIFICATION",
            "APPROVAL_KEY_RECOVERY",
            "PASSWORD_RESET"
        }:
            raise ValueError("Invalid account token purpose")

        if type(current_time) is not int:
            raise ValueError("Invalid current timestamp")

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT
                    id,
                    user_id,
                    token_hash,
                    purpose,
                    created_at,
                    expires_at
                FROM account_tokens
                WHERE token_hash = ?
                  AND purpose = ?
                  AND used_at IS NULL
                  AND expires_at > ?
                """,
                (token_hash, purpose, current_time)
            ).fetchone()

        if row is None:
            return None

        columns = [
            "id",
            "user_id",
            "token_hash",
            "purpose",
            "created_at",
            "expires_at"
        ]

        return dict(zip(columns, row))

    def consume_account_token(
        self, token_hash, purpose, current_time
    ):
        if not isinstance(token_hash, str) or not token_hash:
            raise ValueError("Token hash is required")

        if purpose not in {
            "EMAIL_VERIFICATION",
            "APPROVAL_KEY_RECOVERY",
            "PASSWORD_RESET"
        }:
            raise ValueError("Invalid account token purpose")

        if type(current_time) is not int:
            raise ValueError("Invalid current timestamp")

        with closing(self._connect()) as connection:
            with connection:
                result = connection.execute(
                    """
                    UPDATE account_tokens
                    SET used_at = ?
                    WHERE token_hash = ?
                      AND purpose = ?
                      AND used_at IS NULL
                      AND expires_at > ?
                    """,
                    (
                        current_time,
                        token_hash,
                        purpose,
                        current_time
                    )
                )

        return result.rowcount == 1


    def delete_unverified_user(self, user_id):
        """Delete an unverified account and its associated records."""

        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        with closing(self._connect()) as connection:
            with connection:
                user = connection.execute(
                    """
                    SELECT email_verified
                    FROM users
                    WHERE id = ?
                    """,
                    (user_id,)
                ).fetchone()

                if user is None or user[0] != 0:
                    return False

                connection.execute(
                    "DELETE FROM account_tokens WHERE user_id = ?",
                    (user_id,)
                )

                connection.execute(
                    "DELETE FROM user_sessions WHERE user_id = ?",
                    (user_id,)
                )

                connection.execute(
                    "DELETE FROM pending_approvals WHERE owner_user_id = ?",
                    (user_id,)
                )

                result = connection.execute(
                    """
                    DELETE FROM users
                    WHERE id = ? AND email_verified = 0
                    """,
                    (user_id,)
                )

        return result.rowcount == 1

    # ==========================================
    # ATOMIC EMAIL VERIFICATION
    # ==========================================

    def verify_email_with_token(self, token_hash, current_time):
        if not isinstance(token_hash, str) or not token_hash:
            raise ValueError("Verification token hash is required")

        if type(current_time) is not int or current_time <= 0:
            raise ValueError("Invalid verification timestamp")

        with closing(self._connect()) as connection:
            with connection:
                token = connection.execute(
                    """
                    SELECT id, user_id
                    FROM account_tokens
                    WHERE token_hash = ?
                      AND purpose = 'EMAIL_VERIFICATION'
                      AND used_at IS NULL
                      AND expires_at > ?
                    """,
                    (token_hash, current_time)
                ).fetchone()

                if token is None:
                    return False

                token_id, user_id = token

                updated = connection.execute(
                    """
                    UPDATE users
                    SET email_verified = 1,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (current_time, user_id)
                )

                if updated.rowcount != 1:
                    raise ValueError(
                        "Verification failed: user account not found"
                    )

                consumed = connection.execute(
                    """
                    UPDATE account_tokens
                    SET used_at = ?
                    WHERE id = ?
                      AND used_at IS NULL
                      AND expires_at > ?
                    """,
                    (current_time, token_id, current_time)
                )

                if consumed.rowcount != 1:
                    raise ValueError(
                        "Verification failed: token could not be consumed"
                    )

                return True

    # ==========================================
    # DEVELOPER API KEY MANAGEMENT
    # ==========================================

    # ------------------------------------------------------------------
    # Agent activity log (Phase 7)
    # ------------------------------------------------------------------

    def record_agent_activity(self, api_key_id, user_id, transaction, result, created_at):
        import json
        report = result.get("security_report") or {}
        amount = transaction.get("amount", 0)
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO agent_activity (api_key_id, user_id, transaction_id, network, amount,
                        recipient_address, gateway_status, decision, reasons_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (api_key_id, user_id, str(transaction.get("transaction_id", ""))[:128],
                     str(transaction.get("network", ""))[:32],
                     float(amount) if isinstance(amount, (int, float)) and not isinstance(amount, bool) else 0.0,
                     str(transaction.get("recipient_address", ""))[:128],
                     str(result.get("gateway_status", "")), str(report.get("decision", "")),
                     json.dumps(report.get("reasons", [])[:20]), created_at))

    def list_agent_activity(self, api_key_id, limit=100):
        import json
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT transaction_id, network, amount, recipient_address, gateway_status, decision,
                       reasons_json, created_at
                FROM agent_activity WHERE api_key_id = ? ORDER BY id DESC LIMIT ?
                """, (api_key_id, limit)).fetchall()
        return [{"transaction_id": r[0], "network": r[1], "amount": r[2], "recipient_address": r[3],
                 "gateway_status": r[4], "decision": r[5], "reasons": json.loads(r[6]), "created_at": r[7]}
                for r in rows]

    # ------------------------------------------------------------------
    # Sentinel (Phase 4)
    # ------------------------------------------------------------------

    _WATCH_COLUMNS = ("id, user_id, network, account, label, rules_json, webhook_url, webhook_secret, "
                      "email_alerts, active, last_snapshot_json, last_checked_at, last_error, created_at")

    def _watch_row(self, row, include_secret=False):
        import json
        watch = {
            "id": row[0], "user_id": row[1], "network": row[2], "account": row[3], "label": row[4],
            "rules": json.loads(row[5]), "webhook_url": row[6], "email_alerts": bool(row[8]),
            "active": bool(row[9]), "last_snapshot": json.loads(row[10]) if row[10] else None,
            "last_checked_at": row[11], "last_error": row[12], "created_at": row[13],
        }
        if include_secret:
            watch["webhook_secret"] = row[7]
        return watch

    def create_sentinel_watch(self, user_id, network, account, label, rules, webhook_url,
                              webhook_secret, email_alerts, created_at, max_watches):
        import json
        with closing(self._connect()) as connection:
            connection.isolation_level = None
            connection.execute("BEGIN IMMEDIATE")
            try:
                count = connection.execute(
                    "SELECT COUNT(*) FROM sentinel_watches WHERE user_id = ?", (user_id,)).fetchone()[0]
                if count >= max_watches:
                    connection.execute("ROLLBACK")
                    raise ValueError("Watch limit reached")
                exists = connection.execute(
                    "SELECT 1 FROM sentinel_watches WHERE user_id = ? AND network = ? AND account = ?",
                    (user_id, network, account)).fetchone()
                if exists:
                    connection.execute("ROLLBACK")
                    raise ValueError("This wallet is already on your watchlist")
                cursor = connection.execute(
                    """
                    INSERT INTO sentinel_watches (user_id, network, account, label, rules_json, webhook_url,
                        webhook_secret, email_alerts, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, network, account, label, json.dumps(rules), webhook_url, webhook_secret,
                     1 if email_alerts else 0, created_at))
                connection.execute("COMMIT")
                return cursor.lastrowid
            except ValueError:
                raise
            except Exception:
                connection.execute("ROLLBACK")
                raise

    def list_sentinel_watches(self, user_id):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                f"SELECT {self._WATCH_COLUMNS} FROM sentinel_watches WHERE user_id = ? ORDER BY id",
                (user_id,)).fetchall()
        return [self._watch_row(r) for r in rows]

    def list_active_sentinel_watches(self):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                f"SELECT {self._WATCH_COLUMNS} FROM sentinel_watches WHERE active = 1 ORDER BY id").fetchall()
        return [self._watch_row(r, include_secret=True) for r in rows]

    def delete_sentinel_watch(self, user_id, watch_id):
        with closing(self._connect()) as connection:
            with connection:
                owned = connection.execute(
                    "SELECT 1 FROM sentinel_watches WHERE id = ? AND user_id = ?", (watch_id, user_id)).fetchone()
                if not owned:
                    return False
                connection.execute("DELETE FROM sentinel_alerts WHERE watch_id = ?", (watch_id,))
                connection.execute("DELETE FROM sentinel_watches WHERE id = ?", (watch_id,))
        return True

    def record_sentinel_check(self, watch_id, snapshot, checked_at, error):
        import json
        with closing(self._connect()) as connection:
            with connection:
                if snapshot is None:
                    connection.execute(
                        "UPDATE sentinel_watches SET last_checked_at = ?, last_error = ? WHERE id = ?",
                        (checked_at, error, watch_id))
                else:
                    connection.execute(
                        "UPDATE sentinel_watches SET last_snapshot_json = ?, last_checked_at = ?, last_error = NULL "
                        "WHERE id = ?", (json.dumps(snapshot), checked_at, watch_id))

    def create_sentinel_alert(self, watch_id, user_id, alert, created_at):
        import json
        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO sentinel_alerts (watch_id, user_id, rule, severity, title, details_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (watch_id, user_id, alert["rule"], alert["severity"], alert["title"][:300],
                     json.dumps(alert["details"]), created_at))
        return cursor.lastrowid

    def mark_sentinel_alert_delivered(self, alert_id, delivered):
        import json
        with closing(self._connect()) as connection:
            with connection:
                connection.execute("UPDATE sentinel_alerts SET delivered_json = ? WHERE id = ?",
                                   (json.dumps(delivered), alert_id))

    def list_sentinel_alerts(self, user_id, unacknowledged_only=False, limit=100):
        import json
        query = ("SELECT a.id, a.watch_id, w.network, w.account, w.label, a.rule, a.severity, a.title, "
                 "a.details_json, a.created_at, a.acknowledged_at, a.delivered_json "
                 "FROM sentinel_alerts a JOIN sentinel_watches w ON w.id = a.watch_id WHERE a.user_id = ?")
        if unacknowledged_only:
            query += " AND a.acknowledged_at IS NULL"
        query += " ORDER BY a.id DESC LIMIT ?"
        with closing(self._connect()) as connection:
            rows = connection.execute(query, (user_id, limit)).fetchall()
        return [{"id": r[0], "watch_id": r[1], "network": r[2], "account": r[3], "label": r[4], "rule": r[5],
                 "severity": r[6], "title": r[7], "details": json.loads(r[8]), "created_at": r[9],
                 "acknowledged_at": r[10], "delivered": json.loads(r[11])} for r in rows]

    def acknowledge_sentinel_alert(self, user_id, alert_id, acknowledged_at):
        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    "UPDATE sentinel_alerts SET acknowledged_at = COALESCE(acknowledged_at, ?) "
                    "WHERE id = ? AND user_id = ?", (acknowledged_at, alert_id, user_id))
        return cursor.rowcount == 1

    def record_sentinel_heartbeat(self, ran_at, checked, created, errors):
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO sentinel_heartbeat (id, last_run_at, watches_checked, alerts_created, errors)
                    VALUES (1, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET last_run_at = excluded.last_run_at,
                        watches_checked = excluded.watches_checked, alerts_created = excluded.alerts_created,
                        errors = excluded.errors
                    """, (ran_at, checked, created, errors))

    def get_sentinel_heartbeat(self):
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT last_run_at, watches_checked, alerts_created, errors FROM sentinel_heartbeat WHERE id = 1"
            ).fetchone()
        if row is None:
            return None
        return {"last_run_at": row[0], "watches_checked": row[1], "alerts_created": row[2], "errors": row[3]}

    # ------------------------------------------------------------------
    # AccessShield scan history (Phase 3)
    # ------------------------------------------------------------------

    def save_access_shield_scan(self, user_id, network, account, summary, permissions, changes, scanned_at):
        import json
        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO access_shield_scans
                        (user_id, network, account, scanned_at, summary_json, permissions_json, changes_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, network, account, scanned_at, json.dumps(summary),
                     json.dumps(permissions), json.dumps(changes))
                )
        return cursor.lastrowid

    def _scan_row(self, row, include_permissions=True):
        import json
        result = {"id": row[0], "network": row[1], "account": row[2], "scanned_at": row[3],
                  "summary": json.loads(row[4])}
        if include_permissions:
            result["permissions"] = json.loads(row[5])
            result["changes"] = json.loads(row[6])
        return result

    def latest_access_shield_scan(self, user_id, network, account):
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT id, network, account, scanned_at, summary_json, permissions_json, changes_json
                FROM access_shield_scans WHERE user_id = ? AND network = ? AND account = ?
                ORDER BY id DESC LIMIT 1
                """, (user_id, network, account)
            ).fetchone()
        return self._scan_row(row) if row else None

    def list_access_shield_scans(self, user_id, limit=50):
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT id, network, account, scanned_at, summary_json, permissions_json, changes_json
                FROM access_shield_scans WHERE user_id = ? ORDER BY id DESC LIMIT ?
                """, (user_id, limit)
            ).fetchall()
        return [self._scan_row(r, include_permissions=False) for r in rows]

    def get_access_shield_scan(self, user_id, scan_id):
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT id, network, account, scanned_at, summary_json, permissions_json, changes_json
                FROM access_shield_scans WHERE user_id = ? AND id = ?
                """, (user_id, scan_id)
            ).fetchone()
        return self._scan_row(row) if row else None

    def count_recent_access_shield_scans(self, user_id, since):
        with closing(self._connect()) as connection:
            return connection.execute(
                "SELECT COUNT(*) FROM access_shield_scans WHERE user_id = ? AND scanned_at >= ?",
                (user_id, since)
            ).fetchone()[0]

    # ------------------------------------------------------------------
    # Per-agent policies (Phase 7)
    # ------------------------------------------------------------------

    AGENT_POLICY_NETWORKS = ("near", "ethereum", "bnb", "solana")

    @staticmethod
    def _optional_positive_number(value, name):
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} must be a number or null")
        import math
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"{name} must be a positive number")
        return float(value)

    def set_agent_policy(self, user_id, api_key_id, max_transaction_amount=None,
                         daily_limit=None, allowed_networks=None,
                         always_require_approval=False, updated_at=None):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")
        if type(api_key_id) is not int or api_key_id <= 0:
            raise ValueError("Invalid API key ID")
        max_amount = self._optional_positive_number(max_transaction_amount, "max_transaction_amount")
        daily = self._optional_positive_number(daily_limit, "daily_limit")
        if max_amount is not None and daily is not None and daily < max_amount:
            raise ValueError("daily_limit must be at least max_transaction_amount")
        if allowed_networks is not None:
            if not isinstance(allowed_networks, list) or not allowed_networks:
                raise ValueError("allowed_networks must be a non-empty list or null")
            cleaned = []
            for network in allowed_networks:
                if not isinstance(network, str) or network.strip().lower() not in self.AGENT_POLICY_NETWORKS:
                    raise ValueError("Unsupported network in allowed_networks")
                if network.strip().lower() not in cleaned:
                    cleaned.append(network.strip().lower())
            networks_value = ",".join(cleaned)
        else:
            networks_value = None
        if type(always_require_approval) is not bool:
            raise ValueError("always_require_approval must be true or false")
        if type(updated_at) is not int or updated_at <= 0:
            raise ValueError("Invalid timestamp")

        with closing(self._connect()) as connection:
            with connection:
                owner = connection.execute(
                    "SELECT 1 FROM developer_api_keys WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
                    (api_key_id, user_id)
                ).fetchone()
                if owner is None:
                    return False
                connection.execute(
                    """
                    INSERT INTO agent_key_policies (
                        api_key_id, user_id, max_transaction_amount, daily_limit,
                        allowed_networks, always_require_approval, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(api_key_id) DO UPDATE SET
                        max_transaction_amount = excluded.max_transaction_amount,
                        daily_limit = excluded.daily_limit,
                        allowed_networks = excluded.allowed_networks,
                        always_require_approval = excluded.always_require_approval,
                        updated_at = excluded.updated_at
                    """,
                    (api_key_id, user_id, max_amount, daily, networks_value,
                     1 if always_require_approval else 0, updated_at)
                )
        return True

    def get_agent_policy(self, api_key_id, user_id=None):
        if type(api_key_id) is not int or api_key_id <= 0:
            raise ValueError("Invalid API key ID")
        query = """
            SELECT max_transaction_amount, daily_limit, allowed_networks,
                   always_require_approval, updated_at
            FROM agent_key_policies WHERE api_key_id = ?
        """
        params = [api_key_id]
        if user_id is not None:
            query += " AND user_id = ?"
            params.append(user_id)
        with closing(self._connect()) as connection:
            row = connection.execute(query, params).fetchone()
        if row is None:
            return None
        return {
            "max_transaction_amount": row[0],
            "daily_limit": row[1],
            "allowed_networks": row[2].split(",") if row[2] else None,
            "always_require_approval": bool(row[3]),
            "updated_at": row[4],
        }

    def get_agent_permitted_volume(self, api_key_id, day):
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT amount FROM agent_permitted_volume WHERE api_key_id = ? AND day = ?",
                (api_key_id, day)
            ).fetchone()
        return row[0] if row else 0.0

    def reserve_agent_permitted_volume(self, api_key_id, day, amount, daily_limit):
        """Atomically add ``amount`` to today's permitted volume if it stays within the limit."""
        if type(api_key_id) is not int or api_key_id <= 0 or type(day) is not int:
            raise ValueError("Invalid reservation")
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount < 0:
            raise ValueError("Invalid amount")
        with closing(self._connect()) as connection:
            connection.isolation_level = None
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT amount FROM agent_permitted_volume WHERE api_key_id = ? AND day = ?",
                    (api_key_id, day)
                ).fetchone()
                current = row[0] if row else 0.0
                if daily_limit is not None and current + amount > daily_limit + 1e-12:
                    connection.execute("ROLLBACK")
                    return False
                connection.execute(
                    """
                    INSERT INTO agent_permitted_volume (api_key_id, day, amount) VALUES (?, ?, ?)
                    ON CONFLICT(api_key_id, day) DO UPDATE SET amount = amount + excluded.amount
                    """,
                    (api_key_id, day, float(amount))
                )
                connection.execute("COMMIT")
                return True
            except Exception:
                connection.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Trusted recipients (server-side trust; callers cannot assert it)
    # ------------------------------------------------------------------

    MAX_TRUSTED_RECIPIENTS_PER_USER = 500

    @staticmethod
    def _normalize_trusted_target(network, address):
        if not isinstance(network, str) or not network.strip():
            raise ValueError("Network is required")
        if not isinstance(address, str) or not address.strip():
            raise ValueError("Recipient address is required")
        network = network.strip().lower()
        address = address.strip().lower()
        if len(network) > 32 or len(address) > 128:
            raise ValueError("Network or address is too long")
        return network, address

    def add_trusted_recipient(self, user_id, network, address, label, created_at):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")
        network, address = self._normalize_trusted_target(network, address)
        label = (label or "").strip() if isinstance(label, (str, type(None))) else None
        if label is None or len(label) > 80:
            raise ValueError("Label must be at most 80 characters")
        if type(created_at) is not int or created_at <= 0:
            raise ValueError("Invalid timestamp")

        with closing(self._connect()) as connection:
            with connection:
                count = connection.execute(
                    "SELECT COUNT(*) FROM trusted_recipients WHERE user_id = ?",
                    (user_id,)
                ).fetchone()[0]
                existing = connection.execute(
                    "SELECT id FROM trusted_recipients WHERE user_id = ? AND network = ? AND address = ?",
                    (user_id, network, address)
                ).fetchone()
                if existing:
                    connection.execute(
                        "UPDATE trusted_recipients SET label = ? WHERE id = ?",
                        (label, existing[0])
                    )
                    return existing[0]
                if count >= self.MAX_TRUSTED_RECIPIENTS_PER_USER:
                    raise ValueError("Trusted recipient limit reached")
                cursor = connection.execute(
                    """
                    INSERT INTO trusted_recipients (user_id, network, address, label, created_at)
                    SELECT id, ?, ?, ?, ? FROM users WHERE id = ? AND email_verified = 1
                    """,
                    (network, address, label, created_at, user_id)
                )
        if cursor.rowcount != 1:
            raise ValueError("Verified user account not found")
        return cursor.lastrowid

    def list_trusted_recipients(self, user_id):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT id, network, address, label, created_at
                FROM trusted_recipients WHERE user_id = ?
                ORDER BY network, address
                """,
                (user_id,)
            ).fetchall()
        return [
            {"id": r[0], "network": r[1], "address": r[2], "label": r[3], "created_at": r[4]}
            for r in rows
        ]

    def remove_trusted_recipient(self, user_id, recipient_id):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")
        if type(recipient_id) is not int or recipient_id <= 0:
            raise ValueError("Invalid trusted recipient ID")
        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    "DELETE FROM trusted_recipients WHERE id = ? AND user_id = ?",
                    (recipient_id, user_id)
                )
        return cursor.rowcount == 1

    def is_trusted_recipient(self, user_id, network, address):
        if type(user_id) is not int or user_id <= 0:
            return False
        try:
            network, address = self._normalize_trusted_target(network, address)
        except ValueError:
            return False
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT 1 FROM trusted_recipients WHERE user_id = ? AND network = ? AND address = ?",
                (user_id, network, address)
            ).fetchone()
        return row is not None

    def create_developer_api_key(
        self, user_id, name, key_hash, key_prefix, created_at
    ):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
            raise ValueError("API key name must contain 1 to 80 characters")

        if not isinstance(key_hash, str) or len(key_hash) != 64:
            raise ValueError("Invalid API key hash")

        if not isinstance(key_prefix, str) or not key_prefix.strip():
            raise ValueError("API key prefix is required")

        if type(created_at) is not int or created_at <= 0:
            raise ValueError("Invalid API key creation timestamp")

        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO developer_api_keys (
                        user_id, name, key_hash, key_prefix, created_at
                    )
                    SELECT id, ?, ?, ?, ?
                    FROM users
                    WHERE id = ? AND email_verified = 1
                    """,
                    (
                        name.strip(),
                        key_hash,
                        key_prefix.strip(),
                        created_at,
                        user_id
                    )
                )

        if cursor.rowcount != 1:
            raise ValueError("Verified user account not found")

        return cursor.lastrowid

    def get_developer_api_key(self, key_hash):
        if not isinstance(key_hash, str) or len(key_hash) != 64:
            raise ValueError("Invalid API key hash")

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT
                    k.id,
                    k.user_id,
                    k.name,
                    k.key_hash,
                    k.key_prefix,
                    k.created_at,
                    k.last_used_at
                FROM developer_api_keys AS k
                JOIN users AS u ON u.id = k.user_id
                WHERE k.key_hash = ?
                  AND k.revoked_at IS NULL
                  AND u.email_verified = 1
                """,
                (key_hash,)
            ).fetchone()

        if row is None:
            return None

        columns = [
            "id", "user_id", "name", "key_hash",
            "key_prefix", "created_at", "last_used_at"
        ]
        return dict(zip(columns, row))

    def list_developer_api_keys(self, user_id):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT
                    id, name, key_prefix, created_at,
                    last_used_at, revoked_at
                FROM developer_api_keys
                WHERE user_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (user_id,)
            ).fetchall()

        columns = [
            "id", "name", "key_prefix",
            "created_at", "last_used_at", "revoked_at"
        ]
        return [dict(zip(columns, row)) for row in rows]

    def update_developer_api_key_usage(self, key_id, current_time):
        if type(key_id) is not int or key_id <= 0:
            raise ValueError("Invalid API key ID")

        if type(current_time) is not int or current_time <= 0:
            raise ValueError("Invalid usage timestamp")

        with closing(self._connect()) as connection:
            with connection:
                result = connection.execute(
                    """
                    UPDATE developer_api_keys
                    SET last_used_at = ?
                    WHERE id = ? AND revoked_at IS NULL
                    """,
                    (current_time, key_id)
                )

        return result.rowcount == 1

    def record_developer_api_event(
        self,
        user_id,
        api_key_id,
        event_type,
        http_status,
        created_at,
        gateway_status=None,
        risk_score=None,
        duplicate_inspection=False
    ):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if type(api_key_id) is not int or api_key_id <= 0:
            raise ValueError("Invalid API key ID")

        if event_type not in ("INSPECTION", "RATE_LIMIT"):
            raise ValueError("Invalid analytics event type")

        if type(http_status) is not int or not 100 <= http_status <= 599:
            raise ValueError("Invalid HTTP status")

        if type(created_at) is not int or created_at <= 0:
            raise ValueError("Invalid event timestamp")

        if gateway_status is not None and gateway_status not in (
            "PERMITTED", "APPROVAL_REQUIRED", "REJECTED"
        ):
            raise ValueError("Invalid gateway status")

        if risk_score is not None:
            if type(risk_score) is not int or not 0 <= risk_score <= 100:
                raise ValueError("Invalid risk score")

        if type(duplicate_inspection) is not bool:
            raise ValueError("Duplicate inspection flag must be boolean")

        if event_type == "RATE_LIMIT" and gateway_status is not None:
            raise ValueError("Rate-limit events cannot have a gateway status")

        if event_type == "RATE_LIMIT" and risk_score is not None:
            raise ValueError("Rate-limit events cannot have a risk score")

        with closing(self._connect()) as connection:
            with connection:
                result = connection.execute(
                    """
                    INSERT INTO developer_api_events (
                        user_id, api_key_id, event_type,
                        gateway_status, risk_score,
                        duplicate_inspection, http_status, created_at
                    )
                    SELECT
                        k.user_id, k.id, ?, ?, ?, ?, ?, ?
                    FROM developer_api_keys AS k
                    JOIN users AS u ON u.id = k.user_id
                    WHERE k.id = ?
                      AND k.user_id = ?
                      AND u.email_verified = 1
                    """,
                    (
                        event_type,
                        gateway_status,
                        risk_score,
                        int(duplicate_inspection),
                        http_status,
                        created_at,
                        api_key_id,
                        user_id
                    )
                )

        if result.rowcount != 1:
            raise ValueError("Developer API key ownership could not be verified")

        return result.lastrowid

    def get_developer_api_analytics(
        self,
        user_id,
        limit=50,
        api_key_id=None
    ):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("Limit must be between 1 and 200")

        if api_key_id is not None:
            if type(api_key_id) is not int or api_key_id <= 0:
                raise ValueError("Invalid API key ID")

        with closing(self._connect()) as connection:
            ownership = ""
            parameters = [user_id]

            if api_key_id is not None:
                ownership = " AND api_key_id = ?"
                parameters.append(api_key_id)

            summary = connection.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN event_type = 'INSPECTION'
                        THEN 1 ELSE 0 END) AS total_inspections,
                    SUM(CASE WHEN event_type = 'RATE_LIMIT'
                        THEN 1 ELSE 0 END) AS rate_limit_events,
                    SUM(CASE WHEN gateway_status = 'PERMITTED'
                        THEN 1 ELSE 0 END) AS permitted,
                    SUM(CASE WHEN gateway_status = 'APPROVAL_REQUIRED'
                        THEN 1 ELSE 0 END) AS approval_required,
                    SUM(CASE WHEN gateway_status = 'REJECTED'
                        THEN 1 ELSE 0 END) AS rejected,
                    SUM(CASE WHEN duplicate_inspection = 1
                        THEN 1 ELSE 0 END) AS duplicate_inspections,
                    AVG(CASE WHEN event_type = 'INSPECTION'
                        THEN risk_score END) AS average_risk_score,
                    MAX(CASE WHEN event_type = 'INSPECTION'
                        THEN risk_score END) AS highest_risk_score
                FROM developer_api_events
                WHERE user_id = ?
                """ + ownership,
                parameters
            ).fetchone()

            events = connection.execute(
                """
                SELECT
                    e.id,
                    e.api_key_id,
                    k.name AS api_key_name,
                    e.event_type,
                    e.gateway_status,
                    e.risk_score,
                    e.duplicate_inspection,
                    e.http_status,
                    e.created_at
                FROM developer_api_events AS e
                JOIN developer_api_keys AS k ON k.id = e.api_key_id
                WHERE e.user_id = ?
                """ + ownership + """
                ORDER BY e.created_at DESC, e.id DESC
                LIMIT ?
                """,
                parameters + [limit]
            ).fetchall()

        summary_columns = [
            "total_events",
            "total_inspections",
            "rate_limit_events",
            "permitted",
            "approval_required",
            "rejected",
            "duplicate_inspections",
            "average_risk_score",
            "highest_risk_score"
        ]

        summary_data = dict(zip(summary_columns, summary))

        for key, value in summary_data.items():
            if key in ("average_risk_score",):
                summary_data[key] = round(value, 2) if value is not None else None
            elif value is None:
                summary_data[key] = 0

        event_columns = [
            "id", "api_key_id", "api_key_name",
            "event_type", "gateway_status", "risk_score",
            "duplicate_inspection", "http_status", "created_at"
        ]

        return {
            "summary": summary_data,
            "recent_events": [
                dict(zip(event_columns, row)) for row in events
            ]
        }

    # ==========================================
    # PLATFORM ADMIN ANALYTICS (READ ONLY)
    # ==========================================

    def get_platform_admin_overview(self, current_time, days=30):
        """Return aggregate platform metrics without exposing user PII."""
        if type(current_time) is not int or current_time <= 0:
            raise ValueError("Invalid current timestamp")
        if type(days) is not int or not 1 <= days <= 90:
            raise ValueError("Days must be between 1 and 90")

        start_time = current_time - (days * 86400)
        with closing(self._connect()) as connection:
            user_counts = connection.execute("""
                SELECT
                    COUNT(*) AS total_users,
                    COALESCE(SUM(CASE WHEN email_verified = 1 THEN 1 ELSE 0 END), 0) AS verified_users,
                    COALESCE(SUM(CASE WHEN email_verified = 0 THEN 1 ELSE 0 END), 0) AS unverified_users,
                    COALESCE(SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END), 0) AS new_users_period
                FROM users
            """, (start_time,)).fetchone()

            session_counts = connection.execute("""
                SELECT
                    COUNT(*) AS active_sessions,
                    COUNT(DISTINCT user_id) AS users_with_active_sessions
                FROM user_sessions
                WHERE revoked_at IS NULL AND expires_at > ?
            """, (current_time,)).fetchone()

            api_counts = connection.execute("""
                SELECT
                    COUNT(*) AS total_api_events,
                    COALESCE(SUM(CASE WHEN event_type = 'INSPECTION' THEN 1 ELSE 0 END), 0) AS inspections,
                    COALESCE(SUM(CASE WHEN event_type = 'RATE_LIMIT' THEN 1 ELSE 0 END), 0) AS rate_limit_events,
                    COALESCE(SUM(CASE WHEN gateway_status = 'PERMITTED' THEN 1 ELSE 0 END), 0) AS permitted,
                    COALESCE(SUM(CASE WHEN gateway_status = 'APPROVAL_REQUIRED' THEN 1 ELSE 0 END), 0) AS approval_required,
                    COALESCE(SUM(CASE WHEN gateway_status = 'REJECTED' THEN 1 ELSE 0 END), 0) AS rejected
                FROM developer_api_events
                WHERE created_at >= ?
            """, (start_time,)).fetchone()

            key_counts = connection.execute("""
                SELECT
                    COUNT(*) AS total_api_keys,
                    COALESCE(SUM(CASE WHEN revoked_at IS NULL THEN 1 ELSE 0 END), 0) AS active_api_keys
                FROM developer_api_keys
            """).fetchone()

            # Admin analytics must be read-only: do not invoke the lazy schema
            # migration helper from a dashboard request. If this optional table
            # or its timestamp column is absent, report zero assessments.
            assessment_table_exists = connection.execute("""
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'transaction_assessments'
                LIMIT 1
            """).fetchone() is not None
            assessment_columns = (
                {
                    row[1] for row in connection.execute(
                        "PRAGMA table_info(transaction_assessments)"
                    ).fetchall()
                }
                if assessment_table_exists else set()
            )
            if assessment_table_exists and "assessed_at" in assessment_columns:
                assessment_count = connection.execute("""
                    SELECT COUNT(*) FROM transaction_assessments WHERE
                        (typeof(assessed_at) = 'integer' AND assessed_at >= ?) OR
                        (typeof(assessed_at) != 'integer' AND assessed_at >= datetime(?, 'unixepoch'))
                """, (start_time, start_time)).fetchone()[0]
            else:
                assessment_count = 0

            registration_rows = connection.execute("""
                SELECT date(created_at, 'unixepoch') AS day, COUNT(*) AS registrations
                FROM users
                WHERE created_at >= ?
                GROUP BY date(created_at, 'unixepoch')
                ORDER BY day ASC
            """, (start_time,)).fetchall()

        return {
            "generated_at": current_time,
            "period_days": days,
            "users": dict(zip(("total", "verified", "unverified", "new_in_period"), user_counts)),
            "sessions": dict(zip(("active", "users_with_active_sessions"), session_counts)),
            "developer_api": dict(zip(("events", "inspections", "rate_limits", "permitted", "approval_required", "rejected"), api_counts)),
            "api_keys": dict(zip(("total", "active"), key_counts)),
            "transaction_assessments_in_period": assessment_count,
            "registrations_by_day": [
                {"date": row[0], "registrations": row[1]} for row in registration_rows
            ],
        }

    def revoke_developer_api_key(self, user_id, key_id, revoked_at):
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("Invalid user ID")

        if type(key_id) is not int or key_id <= 0:
            raise ValueError("Invalid API key ID")

        if type(revoked_at) is not int or revoked_at <= 0:
            raise ValueError("Invalid revocation timestamp")

        with closing(self._connect()) as connection:
            with connection:
                result = connection.execute(
                    """
                    UPDATE developer_api_keys
                    SET revoked_at = ?
                    WHERE id = ?
                      AND user_id = ?
                      AND revoked_at IS NULL
                    """,
                    (revoked_at, key_id, user_id)
                )

        return result.rowcount == 1


    # ==========================================
    # NEAR WALLET BEHAVIOUR INVESTIGATION HISTORY
    # ==========================================

    def _validate_wallet_history_owner_user_id(self, owner_user_id):
        if owner_user_id is None:
            return None

        if type(owner_user_id) is not int or owner_user_id <= 0:
            raise ValueError("Invalid wallet history owner ID")

        return owner_user_id

    def save_wallet_behavior_report(
        self, account_id, network, report, created_at=None,
        owner_user_id=None
    ):
        import time

        owner_user_id = self._validate_wallet_history_owner_user_id(
            owner_user_id
        )

        if not isinstance(account_id, str) or not account_id.strip():
            raise ValueError("Wallet account ID is required")

        account_id = account_id.strip().lower()

        if network not in ("mainnet", "testnet"):
            raise ValueError("Invalid NEAR network")

        if not isinstance(report, dict):
            raise ValueError("Investigation report must be an object")

        if report.get("analysis_type") != (
            "deterministic_wallet_behavior_analysis"
        ):
            raise ValueError("Unsupported wallet investigation report")

        if report.get("account_id") != account_id:
            raise ValueError("Report account does not match requested account")

        assessment = report.get("behavioural_assessment")
        if not isinstance(assessment, dict):
            raise ValueError("Invalid behavioural assessment")

        risk_score = assessment.get("risk_score")
        risk_level = assessment.get("risk_level")
        transaction_count = report.get("transaction_count")

        if type(risk_score) is not int or not 0 <= risk_score <= 100:
            raise ValueError("Invalid wallet behaviour risk score")

        if risk_level not in ("LOW", "MEDIUM", "HIGH"):
            raise ValueError("Invalid wallet behaviour risk level")

        if type(transaction_count) is not int or transaction_count < 1:
            raise ValueError("Invalid transaction count")

        if created_at is None:
            created_at = int(time.time())

        if type(created_at) is not int or created_at <= 0:
            raise ValueError("Invalid investigation timestamp")

        report_json = json.dumps(
            report, sort_keys=True, separators=(",", ":")
        )

        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO wallet_behavior_history (
                        account_id, network, risk_score, risk_level,
                        transaction_count, created_at, report_json,
                        owner_user_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        account_id, network, risk_score, risk_level,
                        transaction_count, created_at, report_json,
                        owner_user_id
                    )
                )

        return cursor.lastrowid

    def get_wallet_behavior_history(
        self, account_id, network="mainnet", limit=20,
        owner_user_id=None
    ):
        owner_user_id = self._validate_wallet_history_owner_user_id(
            owner_user_id
        )

        if not isinstance(account_id, str) or not account_id.strip():
            raise ValueError("Wallet account ID is required")

        if network not in ("mainnet", "testnet"):
            raise ValueError("Invalid NEAR network")

        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("History limit must be between 1 and 100")

        query = """
            SELECT id, account_id, network, risk_score, risk_level,
                   transaction_count, created_at
            FROM wallet_behavior_history
            WHERE account_id = ? AND network = ?
        """
        parameters = [
            account_id.strip().lower(),
            network
        ]

        if owner_user_id is not None:
            query += " AND owner_user_id = ?"
            parameters.append(owner_user_id)

        query += """
            ORDER BY created_at DESC, id DESC
            LIMIT ?
        """
        parameters.append(limit)

        with closing(self._connect()) as connection:
            rows = connection.execute(
                query, tuple(parameters)
            ).fetchall()

        columns = (
            "id", "account_id", "network", "risk_score", "risk_level",
            "transaction_count", "created_at"
        )
        return [dict(zip(columns, row)) for row in rows]

    def get_wallet_behavior_report(
        self, report_id, owner_user_id=None
    ):
        owner_user_id = self._validate_wallet_history_owner_user_id(
            owner_user_id
        )

        if type(report_id) is not int or report_id <= 0:
            raise ValueError("Invalid investigation report ID")

        query = """
            SELECT id, account_id, network, risk_score, risk_level,
                   transaction_count, created_at, report_json
            FROM wallet_behavior_history
            WHERE id = ?
        """
        parameters = [report_id]

        if owner_user_id is not None:
            query += " AND owner_user_id = ?"
            parameters.append(owner_user_id)

        with closing(self._connect()) as connection:
            row = connection.execute(
                query, tuple(parameters)
            ).fetchone()

        if row is None:
            return None

        columns = (
            "id", "account_id", "network", "risk_score", "risk_level",
            "transaction_count", "created_at", "report_json"
        )
        result = dict(zip(columns, row))
        result["report"] = json.loads(result.pop("report_json"))
        return result
