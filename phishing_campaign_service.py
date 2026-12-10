"""
Phishing Campaign Service – SQLite (local dev) / Postgres (production)
Campaigns, recipients, and open-events are stored either in a local SQLite
file or, when DATABASE_URL is set, a real Postgres database so data survives
restarts on hosts without persistent disks (e.g. Render's free tier).
"""

import csv
import io
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

try:
    import psycopg2
    import psycopg2.errors
    import psycopg2.pool
except ImportError:
    psycopg2 = None

import geoip
from config import config

# ---------------------------------------------------------------------------
# Database connection
# ---------------------------------------------------------------------------

_db_lock = threading.Lock()
_db_initialized = False
_db_init_guard = threading.Lock()

# When set, all data lives in this Postgres database instead of local SQLite.
_DATABASE_URL = os.environ.get("DATABASE_URL", "")

# Overridable so a persistent disk can be mounted elsewhere in production;
# defaults to a file next to this module. Only used when DATABASE_URL isn't
# set. NOTE: on ephemeral filesystems (e.g. Render's free tier) this file -
# and all data in it - is wiped on every redeploy/restart.
_DB_PATH = Path(os.environ.get("SQLITE_DB_PATH", Path(__file__).parent / "data" / "phishing.db"))


def _using_postgres() -> bool:
    return bool(_DATABASE_URL)


class _PGCursorProxy:
    """Translates SQLite-style `?` placeholders to psycopg2-style `%s` so
    every existing call site works unmodified against Postgres."""

    def __init__(self, cursor):
        self._cursor = cursor

    def execute(self, sql, params=()):
        return self._cursor.execute(sql.replace("?", "%s"), params)

    def executemany(self, sql, seq_of_params):
        return self._cursor.executemany(sql.replace("?", "%s"), seq_of_params)

    def __getattr__(self, name):
        return getattr(self._cursor, name)


_pg_pool = None
_pg_pool_lock = threading.Lock()


def _get_pg_pool():
    """Lazily-created, process-wide Postgres connection pool. Each gunicorn
    worker gets its own pool; connections are kept open and reused instead of
    paying a fresh TCP+TLS handshake to the (geographically distant) Neon
    host on every single query, which was previously dominating request
    latency in production."""
    global _pg_pool
    if _pg_pool is None:
        with _pg_pool_lock:
            if _pg_pool is None:
                _pg_pool = psycopg2.pool.ThreadedConnectionPool(1, 10, _DATABASE_URL)
    return _pg_pool


class _PGConnProxy:
    def __init__(self, conn, pool):
        self._conn = conn
        self._pool = pool
        self._returned = False

    def cursor(self):
        return _PGCursorProxy(self._conn.cursor())

    def close(self):
        # Existing call sites all call conn.close() when done - return the
        # underlying connection to the pool instead of actually closing the
        # socket, so the next _get_conn() call can reuse it.
        if not self._returned:
            self._returned = True
            self._pool.putconn(self._conn)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _get_conn():
    """Return a DB connection - Postgres if DATABASE_URL is set (production),
    otherwise a local SQLite file (local dev)."""
    if _using_postgres():
        if psycopg2 is None:
            raise RuntimeError("DATABASE_URL is set but psycopg2 is not installed.")
        pool = _get_pg_pool()
        raw = pool.getconn()
        return _PGConnProxy(raw, pool)
    _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(_DB_PATH), timeout=30, check_same_thread=False)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row_to_dict(cursor, row) -> dict:
    """Convert a DB row to a dict using column names from cursor description
    (the DB-API 2.0 `.description` format is identical for sqlite3 and
    psycopg2, so this works unmodified against either)."""
    return {col[0]: val for col, val in zip(cursor.description, row)}


def _fetchone_dict(cursor) -> dict | None:
    row = cursor.fetchone()
    if row is None:
        return None
    return _row_to_dict(cursor, row)


def _fetchall_dict(cursor) -> list[dict]:
    rows = cursor.fetchall()
    return [_row_to_dict(cursor, r) for r in rows]


def _table_columns(cursor, table_name: str) -> set:
    """Column names for a table - used by the idempotent schema-upgrade
    checks below, since SQLite and Postgres each need a different query."""
    if _using_postgres():
        cursor.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name = ?",
            (table_name,),
        )
        return {row[0] for row in cursor.fetchall()}
    return {row[1] for row in cursor.execute(f"PRAGMA table_info({table_name})").fetchall()}


def mask_phone(phone: str | None) -> str:
    """Mask a phone number for display, keeping the country code and the
    first 2 + last 2 digits visible (e.g. '+919876543210' -> '+91 98****10').
    The raw number is still used internally for sending; this is applied only
    to API responses. Returns '' unchanged for missing/blank input."""
    if not phone:
        return phone or ""
    phone = phone.strip()
    has_plus = phone.startswith("+")
    digits = re.sub(r"\D", "", phone)
    if len(digits) <= 6:
        return phone  # too short to usefully mask
    # Heuristic: first 2-3 digits are treated as country code (kept visible),
    # then 2 more digits of the subscriber number, then mask, then last 2.
    cc_len = 2
    visible_head = digits[:cc_len + 2]
    visible_tail = digits[-2:]
    masked_len = max(0, len(digits) - len(visible_head) - len(visible_tail))
    masked = "*" * masked_len
    result = f"{visible_head[:cc_len]} {visible_head[cc_len:]}{masked}{visible_tail}"
    return f"+{result}" if has_plus else result


def _is_duplicate_key_error(exc: Exception) -> bool:
    if isinstance(exc, sqlite3.IntegrityError):
        return True
    if psycopg2 is not None and isinstance(exc, psycopg2.errors.UniqueViolation):
        return True
    return "unique constraint" in str(exc).lower()


# ---------------------------------------------------------------------------
# Schema initialisation
# ---------------------------------------------------------------------------

def _init_db():
    """Create tables if they don't already exist (idempotent)."""
    ddl_statements = [
        """
        CREATE TABLE IF NOT EXISTS campaigns (
            id               TEXT    NOT NULL PRIMARY KEY,
            name             TEXT    NOT NULL,
            subject          TEXT    NOT NULL,
            body_html        TEXT    NOT NULL,
            sender_name      TEXT    NOT NULL DEFAULT 'Security Team',
            redirect_url     TEXT    NOT NULL DEFAULT '',
            training_url     TEXT    NOT NULL DEFAULT '',
            status           TEXT    NOT NULL DEFAULT 'draft',
            created_at       TEXT    NOT NULL,
            updated_at       TEXT    NOT NULL,
            total_sent       INTEGER NOT NULL DEFAULT 0,
            total_opened     INTEGER NOT NULL DEFAULT 0,
            total_clicked    INTEGER NOT NULL DEFAULT 0,
            total_failed     INTEGER NOT NULL DEFAULT 0,
            total_duplicates INTEGER NOT NULL DEFAULT 0,
            total_submitted  INTEGER NOT NULL DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS recipients (
            id             TEXT    NOT NULL PRIMARY KEY,
            campaign_id    TEXT    NOT NULL,
            email          TEXT    NOT NULL,
            name           TEXT    NOT NULL,
            tracking_token TEXT    NOT NULL UNIQUE,
            status         TEXT    NOT NULL DEFAULT 'pending',
            sent_at        TEXT,
            opened_at      TEXT,
            open_count     INTEGER NOT NULL DEFAULT 0,
            click_count    INTEGER NOT NULL DEFAULT 0,
            clicked_at     TEXT,
            failed_at      TEXT,
            fail_reason    TEXT,
            send_count     INTEGER NOT NULL DEFAULT 0,
            submitted_at   TEXT,
            submit_count   INTEGER NOT NULL DEFAULT 0,
            created_at     TEXT    NOT NULL,
            UNIQUE (campaign_id, email)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS events (
            id          TEXT NOT NULL PRIMARY KEY,
            campaign_id TEXT NOT NULL,
            email       TEXT NOT NULL,
            event_type  TEXT NOT NULL,
            token       TEXT NOT NULL,
            occurred_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS campaign_runs (
            campaign_id   TEXT NOT NULL PRIMARY KEY,
            tenant_id     TEXT NOT NULL DEFAULT 'default',
            campaign_name TEXT NOT NULL DEFAULT '',
            first_sent_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS send_jobs (
            campaign_id    TEXT NOT NULL PRIMARY KEY,
            state          TEXT NOT NULL,
            label          TEXT NOT NULL DEFAULT '',
            queued         INTEGER NOT NULL DEFAULT 0,
            total          INTEGER NOT NULL DEFAULT 0,
            sent           INTEGER NOT NULL DEFAULT 0,
            failed         INTEGER NOT NULL DEFAULT 0,
            skipped_invalid INTEGER NOT NULL DEFAULT 0,
            error          TEXT,
            error_detail   TEXT,
            started_at     TEXT NOT NULL,
            finished_at    TEXT
        )
        """,
    ]
    # Indexes for performance – idempotent (IF NOT EXISTS)
    index_statements = [
        "CREATE INDEX IF NOT EXISTS IX_recipients_campaign_id ON recipients (campaign_id)",
        "CREATE INDEX IF NOT EXISTS IX_recipients_campaign_status ON recipients (campaign_id, status)",
        "CREATE INDEX IF NOT EXISTS IX_events_campaign_id ON events (campaign_id)",
        "CREATE INDEX IF NOT EXISTS IX_events_token ON events (token)",
        "CREATE INDEX IF NOT EXISTS IX_events_campaign_type ON events (campaign_id, event_type)",
        "CREATE INDEX IF NOT EXISTS IX_campaign_runs_tenant_id ON campaign_runs (tenant_id)",
    ]

    # Online schema upgrades for recipient device metadata (idempotent).
    # SQLite has no "ADD COLUMN IF NOT EXISTS", so check PRAGMA table_info first.
    device_columns = [
        "opened_device_type", "opened_os", "opened_ip", "opened_ua",
        "clicked_device_type", "clicked_os", "clicked_ip", "clicked_ua",
        # JSON blobs from geoip.lookup() - approximate location/ISP/hostname.
        "opened_geo", "clicked_geo",
    ]

    with _db_lock:
        conn = _get_conn()
        try:
            cursor = conn.cursor()
            if _using_postgres():
                # Every gunicorn worker process has its own in-memory
                # _db_initialized flag, so all of them race to run this DDL
                # on the first request after a restart. Without this lock,
                # concurrent CREATE TABLE IF NOT EXISTS statements can raise
                # a duplicate key error on Postgres's pg_type catalog, since
                # the existence check and the catalog insert aren't atomic
                # across sessions. This transaction-scoped lock serializes
                # them and releases itself automatically on commit/rollback.
                cursor.execute("SELECT pg_advisory_xact_lock(727311)")
            for ddl in ddl_statements:
                cursor.execute(ddl)
            existing_cols = _table_columns(cursor, "recipients")
            for col in device_columns:
                if col not in existing_cols:
                    cursor.execute(f"ALTER TABLE recipients ADD COLUMN {col} TEXT")
            existing_campaign_cols = _table_columns(cursor, "campaigns")
            if "email_config_id" not in existing_campaign_cols:
                cursor.execute("ALTER TABLE campaigns ADD COLUMN email_config_id TEXT")
            if "scheduled_at" not in existing_campaign_cols:
                cursor.execute("ALTER TABLE campaigns ADD COLUMN scheduled_at TEXT")
            if "tenant_id" not in existing_campaign_cols:
                cursor.execute("ALTER TABLE campaigns ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'")
                cursor.execute("CREATE INDEX IF NOT EXISTS IX_campaigns_tenant_id ON campaigns (tenant_id)")
            # WhatsApp channel support (additive, idempotent) - existing rows
            # default to 'email' so every campaign created before this change
            # keeps behaving exactly as it did.
            if "channel" not in existing_campaign_cols:
                cursor.execute("ALTER TABLE campaigns ADD COLUMN channel TEXT NOT NULL DEFAULT 'email'")
            if "whatsapp_config_id" not in existing_campaign_cols:
                cursor.execute("ALTER TABLE campaigns ADD COLUMN whatsapp_config_id TEXT")
            if "message_body" not in existing_campaign_cols:
                cursor.execute("ALTER TABLE campaigns ADD COLUMN message_body TEXT")
            if "training_url" not in existing_campaign_cols:
                cursor.execute("ALTER TABLE campaigns ADD COLUMN training_url TEXT NOT NULL DEFAULT ''")
            existing_recipient_cols = _table_columns(cursor, "recipients")
            if "phone" not in existing_recipient_cols:
                cursor.execute("ALTER TABLE recipients ADD COLUMN phone TEXT")
            # "Submitted" signal: the recipient reached the landing page's final
            # step (e.g. entered a mobile number and pressed Continue) - stronger
            # evidence than a click. The value typed is never stored; only the
            # fact that a submit happened, who, and when.
            if "submitted_at" not in existing_recipient_cols:
                cursor.execute("ALTER TABLE recipients ADD COLUMN submitted_at TEXT")
            if "submit_count" not in existing_recipient_cols:
                cursor.execute("ALTER TABLE recipients ADD COLUMN submit_count INTEGER NOT NULL DEFAULT 0")
            if "total_submitted" not in existing_campaign_cols:
                cursor.execute("ALTER TABLE campaigns ADD COLUMN total_submitted INTEGER NOT NULL DEFAULT 0")
            for idx in index_statements:
                cursor.execute(idx)
            # Backfill the permanent run ledger from campaigns that already
            # sent something, so existing companies start with a correct
            # lifetime count. Idempotent (ON CONFLICT DO NOTHING). Campaigns
            # deleted before this ledger existed left no trace here and can't
            # be recovered from this table.
            cursor.execute("""
                INSERT INTO campaign_runs (campaign_id, tenant_id, campaign_name, first_sent_at)
                SELECT c.id, c.tenant_id, c.name, MIN(r.sent_at)
                FROM campaigns c
                JOIN recipients r ON r.campaign_id = c.id
                WHERE r.sent_at IS NOT NULL
                GROUP BY c.id, c.tenant_id, c.name
                ON CONFLICT (campaign_id) DO NOTHING
            """)
            # Idempotent invariant repair (CLICKED => OPENED): recipients
            # that clicked without an observed pixel hit - including every row
            # from before mark_clicked promoted opens - get opened_at set to
            # their click time, then campaign counters are re-derived from the
            # recipient rows so the dashboard can never show clicked > opened.
            # No-op once the data is consistent.
            cursor.execute("""
                UPDATE recipients
                SET opened_at = clicked_at, status = 'opened'
                WHERE clicked_at IS NOT NULL AND opened_at IS NULL AND status != 'failed'
            """)
            cursor.execute("""
                UPDATE campaigns
                SET total_opened = (SELECT COUNT(*) FROM recipients r
                                    WHERE r.campaign_id = campaigns.id AND r.opened_at IS NOT NULL)
                WHERE total_opened != (SELECT COUNT(*) FROM recipients r
                                       WHERE r.campaign_id = campaigns.id AND r.opened_at IS NOT NULL)
            """)
            # A send job's actual work happens on a background thread inside
            # one gunicorn worker process - only its DB row (send_jobs)
            # survives a restart. If the process was killed/redeployed while
            # a job was mid-flight (queued/validating/sending), that thread
            # is gone forever but the row still says "in progress", which
            # permanently blocks ever starting a new send for that campaign
            # (see start_send_job's guard) and leaves the UI showing it stuck.
            # Runs once per startup, before anything can create a new job.
            cursor.execute("""
                UPDATE send_jobs
                SET state = 'error',
                    error = 'Interrupted by a server restart before this finished - resend to try again.',
                    finished_at = ?
                WHERE state IN ('queued', 'validating', 'sending')
            """, (_utcnow_iso(),))
            conn.commit()
        finally:
            # Always return the connection to the pool, even on failure -
            # otherwise a mid-transaction exception here leaks a checked-out
            # connection on every retry until the pool is exhausted and
            # unrelated queries elsewhere in the app start failing too.
            conn.close()
    if _using_postgres():
        logging.info("Postgres schema initialised.")
    else:
        logging.info(f"SQLite schema initialised at {_DB_PATH}.")


# DB is initialised lazily on first use – not at import time.
# This prevents a DB connection failure from crashing func start and
# blocking all 0 functions from loading.
def _ensure_db_ready():
    global _db_initialized
    if _db_initialized:
        return
    # Guard first-time init so concurrent requests don't run init twice.
    with _db_init_guard:
        if _db_initialized:
            return
        _init_db()
        _db_initialized = True


# ---------------------------------------------------------------------------
# Send-job tracking (persisted, not in-memory)
#
# Gunicorn runs multiple worker *processes* (see _get_pg_pool above), each
# with its own memory. A send job started by the worker that handles the
# POST /send request is invisible to whichever worker later handles the
# GET /send/status poll - an in-memory dict here would only be correct when
# both requests happen to land on the same worker. Persisting to the DB
# makes job state visible to every worker uniformly.
# ---------------------------------------------------------------------------

def get_send_job(campaign_id: str) -> dict | None:
    _ensure_db_ready()
    conn = _get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM send_jobs WHERE campaign_id = ?", (campaign_id,))
    row = _fetchone_dict(cursor)
    conn.close()
    return row


def start_send_job(campaign_id: str, label: str, queued: int) -> bool:
    """Register a new job, unless one is already running for this campaign.
    Returns False (and leaves the existing job untouched) if one is running."""
    _ensure_db_ready()
    now = _utcnow_iso()
    with _db_lock:
        conn = _get_conn()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT state FROM send_jobs WHERE campaign_id = ?", (campaign_id,))
            existing = _fetchone_dict(cursor)
            if existing and existing["state"] in ("queued", "validating", "sending"):
                return False
            cursor.execute("""
                INSERT INTO send_jobs (campaign_id, state, label, queued, total, sent, failed,
                                        skipped_invalid, error, error_detail, started_at, finished_at)
                VALUES (?, 'queued', ?, ?, 0, 0, 0, 0, NULL, NULL, ?, NULL)
                ON CONFLICT (campaign_id) DO UPDATE SET
                    state = 'queued', label = excluded.label, queued = excluded.queued,
                    total = 0, sent = 0, failed = 0, skipped_invalid = 0,
                    error = NULL, error_detail = NULL,
                    started_at = excluded.started_at, finished_at = NULL
            """, (campaign_id, label, queued, now))
            conn.commit()
            return True
        finally:
            conn.close()


def update_send_job(campaign_id: str, **fields) -> None:
    if not fields:
        return
    _ensure_db_ready()
    with _db_lock:
        conn = _get_conn()
        try:
            cursor = conn.cursor()
            set_clause = ", ".join(f"{k} = ?" for k in fields)
            cursor.execute(
                f"UPDATE send_jobs SET {set_clause} WHERE campaign_id = ?",
                (*fields.values(), campaign_id),
            )
            conn.commit()
        finally:
            conn.close()


class PhishingCampaignService:
    """Service layer for the phishing-awareness dashboard (SQLite backend)."""

    def __init__(self, tenant_id: str = "default"):
        _ensure_db_ready()  # lazy init – safe to call multiple times
        cfg = config.get_phishing_config()
        self._base_url = cfg["base_url"].rstrip("/")
        self.tenant_id = tenant_id or "default"

    # ------------------------------------------------------------------
    # Campaign CRUD
    # ------------------------------------------------------------------

    def create_campaign(self, name: str, subject: str, body_html: str,
                        sender_name: str = "Security Team",
                        redirect_url: str = "",
                        email_config_id: str | None = None,
                        channel: str = "email",
                        whatsapp_config_id: str | None = None,
                        message_body: str | None = None,
                        training_url: str = "") -> dict:
        campaign_id = str(uuid.uuid4())
        now = _utcnow_iso()
        row = {
            "id": campaign_id, "name": name, "subject": subject,
            "body_html": body_html, "sender_name": sender_name,
            "redirect_url": redirect_url, "email_config_id": email_config_id,
            "channel": channel or "email", "whatsapp_config_id": whatsapp_config_id,
            "message_body": message_body, "training_url": training_url or "",
            "status": "draft", "created_at": now, "updated_at": now,
            "total_sent": 0, "total_opened": 0, "total_clicked": 0,
            "total_failed": 0, "total_duplicates": 0, "tenant_id": self.tenant_id,
        }
        with _db_lock:
            conn = _get_conn()
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO campaigns
                  (id, name, subject, body_html, sender_name, redirect_url, email_config_id,
                   channel, whatsapp_config_id, message_body, training_url, status,
                   created_at, updated_at, total_sent, total_opened, total_clicked,
                   total_failed, total_duplicates, tenant_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (row["id"], row["name"], row["subject"], row["body_html"],
                  row["sender_name"], row["redirect_url"], row["email_config_id"],
                  row["channel"], row["whatsapp_config_id"], row["message_body"], row["training_url"], row["status"],
                  row["created_at"], row["updated_at"], 0, 0, 0, 0, 0, self.tenant_id))
            conn.commit()
            conn.close()
        logging.info(f"Campaign created: {campaign_id} – {name} (tenant={self.tenant_id}, channel={row['channel']})")
        return row

    def list_campaigns(self) -> list:
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM campaigns WHERE tenant_id = ? ORDER BY created_at DESC", (self.tenant_id,))
        rows = _fetchall_dict(cursor)
        conn.close()
        return rows

    def get_campaign(self, campaign_id: str) -> dict | None:
        """Tenant-scoped: returns None for another tenant's campaign, same
        as not found, so callers' existing 404 handling enforces isolation
        without needing their own tenant checks."""
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM campaigns WHERE id = ? AND tenant_id = ?", (campaign_id, self.tenant_id))
        row = _fetchone_dict(cursor)
        conn.close()
        return row

    def set_scheduled_at(self, campaign_id: str, scheduled_at: str | None) -> None:
        with _db_lock:
            conn = _get_conn()
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE campaigns SET scheduled_at = ?, updated_at = ? WHERE id = ?",
                (scheduled_at, _utcnow_iso(), campaign_id),
            )
            conn.commit()
            conn.close()

    def list_due_scheduled_campaigns(self) -> list:
        """Draft campaigns whose scheduled send time has arrived."""
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM campaigns WHERE status = 'draft' AND scheduled_at IS NOT NULL AND scheduled_at <= ?",
            (_utcnow_iso(),),
        )
        rows = _fetchall_dict(cursor)
        conn.close()
        return rows

    def update_campaign_stats(self, campaign_id: str,
                              sent_delta: int = 0, opened_delta: int = 0,
                              clicked_delta: int = 0, failed_delta: int = 0,
                              duplicate_delta: int = 0, submitted_delta: int = 0):
        # SQLite's MAX() doubles as a scalar 2-arg function; Postgres's MAX is
        # aggregate-only and needs GREATEST() for this same floor-at-zero use.
        floor_fn = "GREATEST" if _using_postgres() else "MAX"
        with _db_lock:
            conn = _get_conn()
            cursor = conn.cursor()
            cursor.execute(f"""
                UPDATE campaigns
                SET total_sent       = {floor_fn}(0, total_sent       + ?),
                    total_opened     = {floor_fn}(0, total_opened     + ?),
                    total_clicked    = {floor_fn}(0, total_clicked    + ?),
                    total_failed     = {floor_fn}(0, total_failed     + ?),
                    total_duplicates = {floor_fn}(0, total_duplicates + ?),
                    total_submitted  = {floor_fn}(0, total_submitted  + ?),
                    updated_at       = ?,
                    status = CASE
                        WHEN status = 'draft' AND ? > 0 THEN 'active'
                        ELSE status
                    END
                WHERE id = ?
            """, (sent_delta, opened_delta, clicked_delta, failed_delta,
                  duplicate_delta, submitted_delta, _utcnow_iso(), sent_delta, campaign_id))
            conn.commit()
            conn.close()

    # ------------------------------------------------------------------
    # Recipients
    # ------------------------------------------------------------------

    def add_recipients(self, campaign_id: str, recipients: list[dict]) -> list[dict]:
        """Bulk-insert recipients.

        For large lists (e.g. 4,500 entries) a naive per-row SELECT+INSERT loop
        does 9,000+ round-trips and can exceed the gunicorn worker timeout.
        This implementation:
          1. Issues ONE batched SELECT to find which emails already exist.
          2. Issues ONE executemany INSERT for all new rows.
          3. Falls back to a per-row insert only on the rare unique-constraint
             race so a single bad row never aborts the whole batch.

        Time complexity: O(N) DB calls collapses to O(2) for N recipients.

        WhatsApp recipients (entries with a `phone` but no `email`): the
        `email` column predates this feature and still carries a NOT NULL +
        UNIQUE(campaign_id, email) constraint that SQLite can't cheaply drop
        without a full table rebuild. Rather than risk that migration, we
        reuse the same column as the dedup identity key by storing the
        normalized phone number into it too - the real number always also
        lives in the dedicated `phone` column, which is what's used for
        actually sending and for display. This keeps the change additive and
        non-destructive to the existing SQLite file.
        """
        if not recipients:
            return []
        now = _utcnow_iso()

        # Normalize and de-duplicate input within this batch. For email
        # recipients: lower-case email. For WhatsApp (phone-only) recipients:
        # normalize the phone number and use it as both the identity key
        # (stored in `email`) and the actual number (stored in `phone`).
        seen_in_batch: set[str] = set()
        normalized: list[dict] = []
        for r in recipients:
            email = (r.get("email") or "").strip().lower()
            phone = (r.get("phone") or "").strip()
            if not email and phone:
                identity = phone
                if identity in seen_in_batch:
                    continue
                seen_in_batch.add(identity)
                normalized.append({"email": identity, "phone": phone, "name": r.get("name", phone)})
                continue
            if not email or email in seen_in_batch:
                continue
            seen_in_batch.add(email)
            normalized.append({"email": email, "phone": None, "name": r.get("name", email)})

        if not normalized:
            return []

        conn = _get_conn()
        cursor = conn.cursor()
        try:
            # ---- Step 1: batched existence check ----
            # Chunk to keep well under SQLite's bound-parameter limit per query.
            existing_by_email: dict[str, dict] = {}
            CHUNK = 500
            emails = [r["email"] for r in normalized]
            for i in range(0, len(emails), CHUNK):
                chunk = emails[i:i + CHUNK]
                placeholders = ",".join(["?"] * len(chunk))
                cursor.execute(
                    f"SELECT * FROM recipients WHERE campaign_id = ? "
                    f"AND email IN ({placeholders})",
                    (campaign_id, *chunk),
                )
                for row in _fetchall_dict(cursor):
                    existing_by_email[row["email"].lower()] = row

            # ---- Step 2: build NEW rows for emails not already present ----
            new_rows: list[dict] = []
            created: list[dict] = []
            for r in normalized:
                if r["email"] in existing_by_email:
                    created.append(existing_by_email[r["email"]])
                    continue
                new_rows.append({
                    "id": str(uuid.uuid4()),
                    "campaign_id": campaign_id,
                    "email": r["email"],
                    "phone": r.get("phone"),
                    "name": r["name"],
                    "tracking_token": secrets.token_urlsafe(24),
                    "status": "pending",
                    "sent_at": None,
                    "opened_at": None,
                    "open_count": 0,
                    "click_count": 0,
                    "clicked_at": None,
                    "created_at": now,
                })

            # ---- Step 3: batched INSERT via executemany ----
            if new_rows:
                insert_sql = """
                    INSERT INTO recipients
                      (id, campaign_id, email, phone, name, tracking_token, status,
                       sent_at, opened_at, open_count, click_count, clicked_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """
                params = [
                    (row["id"], row["campaign_id"], row["email"], row["phone"], row["name"],
                     row["tracking_token"], row["status"],
                     row["sent_at"], row["opened_at"],
                     row["open_count"], row["click_count"],
                     row["clicked_at"], row["created_at"])
                    for row in new_rows
                ]
                try:
                    cursor.executemany(insert_sql, params)
                except Exception as exc:
                    if not _is_duplicate_key_error(exc):
                        raise
                    # Rare race: another worker inserted the same email between
                    # our SELECT and INSERT. Retry the remaining rows one-by-one
                    # so a single duplicate doesn't lose the whole batch.
                    conn.rollback()
                    for row in new_rows:
                        try:
                            cursor.execute(insert_sql,
                                           (row["id"], row["campaign_id"], row["email"], row["phone"], row["name"],
                                            row["tracking_token"], row["status"],
                                            row["sent_at"], row["opened_at"],
                                            row["open_count"], row["click_count"],
                                            row["clicked_at"], row["created_at"]))
                        except Exception as inner:
                            if not _is_duplicate_key_error(inner):
                                raise
                created.extend(new_rows)

            conn.commit()
        finally:
            conn.close()

        return created

    def delete_campaign(self, campaign_id: str) -> bool:
        with _db_lock:
            conn = _get_conn()
            cursor = conn.cursor()
            # Check ownership first - otherwise the events/recipients deletes
            # below would wipe another tenant's data as a side effect even
            # though their campaigns row itself is correctly left untouched.
            cursor.execute("SELECT 1 FROM campaigns WHERE id = ? AND tenant_id = ?", (campaign_id, self.tenant_id))
            if cursor.fetchone() is None:
                conn.close()
                return False
            cursor.execute("DELETE FROM events      WHERE campaign_id = ?", (campaign_id,))
            cursor.execute("DELETE FROM recipients  WHERE campaign_id = ?", (campaign_id,))
            cursor.execute("DELETE FROM send_jobs   WHERE campaign_id = ?", (campaign_id,))
            cursor.execute("DELETE FROM campaigns   WHERE id = ? AND tenant_id = ?", (campaign_id, self.tenant_id))
            affected = cursor.rowcount
            conn.commit()
            conn.close()
        return affected > 0

    def delete_recipient(self, recipient_id: str) -> bool:
        with _db_lock:
            conn = _get_conn()
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM recipients WHERE id = ?", (recipient_id,))
            rec = _fetchone_dict(cursor)
            if rec:
                cursor.execute("DELETE FROM events WHERE token = ?", (rec["tracking_token"],))
            cursor.execute("DELETE FROM recipients WHERE id = ?", (recipient_id,))
            affected = cursor.rowcount
            conn.commit()
            conn.close()
        if rec and affected:
            self.update_campaign_stats(
                rec["campaign_id"],
                sent_delta=-1 if rec["status"] in ("sent", "opened", "failed") else 0,
                opened_delta=-1 if rec["status"] == "opened" else 0,
                clicked_delta=-1 if (rec.get("click_count") or 0) > 0 else 0,
                failed_delta=-1 if rec["status"] == "failed" else 0,
            )
        return affected > 0

    def reset_for_resend(self, campaign_id: str) -> int:
        now = _utcnow_iso()
        with _db_lock:
            conn = _get_conn()
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM recipients WHERE campaign_id = ?", (campaign_id,))
            recs = cursor.fetchall()
            for rec in recs:
                new_token = secrets.token_urlsafe(24)
                cursor.execute("""
                    UPDATE recipients
                    SET status = 'pending', tracking_token = ?,
                        sent_at = NULL, opened_at = NULL, open_count = 0,
                        click_count = 0, clicked_at = NULL,
                        failed_at = NULL, fail_reason = NULL
                    WHERE id = ?
                """, (new_token, rec[0]))
            cursor.execute("""
                UPDATE campaigns
                SET total_sent = 0, total_opened = 0, total_clicked = 0,
                    total_failed = 0,
                    status = 'draft', updated_at = ?
                WHERE id = ?
            """, (now, campaign_id))
            cursor.execute("DELETE FROM events WHERE campaign_id = ?", (campaign_id,))
            conn.commit()
            conn.close()
        return len(recs)

    def get_sent_at_for_token(self, token: str) -> str:
        """Return the ISO sent_at timestamp for a recipient's tracking token,
        or empty string if not found / not yet sent."""
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("SELECT sent_at FROM recipients WHERE tracking_token = ?", (token,))
        row = cursor.fetchone()
        conn.close()
        return (row[0] if row and row[0] else "") or ""

    def list_recipients(self, campaign_id: str) -> list:
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM recipients WHERE campaign_id = ?", (campaign_id,))
        rows = _fetchall_dict(cursor)
        conn.close()
        return rows

    def mark_opened(self, token: str, *, ip: str = "", user_agent: str = "",
                    device_type: str = "", os_name: str = "") -> bool:
        """Record a tracking-pixel hit. opened_at is claimed atomically (see
        the UPDATE ... WHERE opened_at IS NULL below) so two concurrent
        requests - or a pixel racing a click - can't both count as the
        first open and double-increment the campaign total."""
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("SELECT campaign_id, email FROM recipients WHERE tracking_token = ?", (token,))
        rec = _fetchone_dict(cursor)
        conn.close()
        if not rec:
            return False
        now = _utcnow_iso()
        with _db_lock:
            conn2 = _get_conn()
            c2 = conn2.cursor()
            c2.execute(
                "UPDATE recipients SET opened_at = ? WHERE tracking_token = ? AND opened_at IS NULL",
                (now, token),
            )
            first_open = c2.rowcount == 1
            # A late pixel hit only ever adds to the open evidence: it never
            # touches click fields, and status only moves forward to 'opened'.
            c2.execute("""
                UPDATE recipients
                SET status            = 'opened',
                    open_count        = open_count + 1,
                    opened_device_type= COALESCE(opened_device_type, ?),
                    opened_os         = COALESCE(opened_os, ?),
                    opened_ip         = COALESCE(opened_ip, ?),
                    opened_ua         = COALESCE(opened_ua, ?)
                WHERE tracking_token = ?
            """, (device_type[:30], os_name[:30], ip[:64], user_agent[:300], token))
            c2.execute("""
                INSERT INTO events (id, campaign_id, email, event_type, token, occurred_at)
                VALUES (?, ?, ?, 'open', ?, ?)
            """, (str(uuid.uuid4()), rec["campaign_id"], rec["email"], token, now))
            conn2.commit()
            conn2.close()
        if first_open:
            self.update_campaign_stats(rec["campaign_id"], opened_delta=1)
            self._enrich_geo_async(token, "opened", ip, user_agent)
        return True

    def _enrich_geo_async(self, token: str, kind: str, ip: str, user_agent: str) -> None:
        """Look up the event IP's approximate location/ISP/hostname off the
        request path (a click must redirect immediately, never wait on a
        third-party lookup) and store it beside the event's other details.

        Only called for the FIRST open / click, matching opened_ip/clicked_ip
        which also keep their first value - the location always describes
        the same request the IP does. `kind` is an internal constant, never
        user input, so it's safe to interpolate as a column prefix."""
        if not geoip.enabled() or not ip:
            return

        def _run():
            geo = geoip.lookup(ip, user_agent)
            if not geo:
                return
            blob = json.dumps(geo)
            try:
                with _db_lock:
                    conn = _get_conn()
                    try:
                        c = conn.cursor()
                        c.execute(
                            f"UPDATE recipients SET {kind}_geo = ? WHERE tracking_token = ? AND {kind}_geo IS NULL",
                            (blob, token),
                        )
                        if kind == "clicked":
                            # mark_clicked copies the click's network details onto an
                            # open it inferred; give that open the same location.
                            c.execute(
                                "UPDATE recipients SET opened_geo = ? "
                                "WHERE tracking_token = ? AND opened_geo IS NULL AND opened_ip = ?",
                                (blob, token, ip[:64]),
                            )
                        conn.commit()
                    finally:
                        conn.close()
            except Exception as exc:
                logging.warning(f"Could not store GeoIP details: {exc.__class__.__name__}")

        threading.Thread(target=_run, daemon=True, name="geoip-enrich").start()

    def mark_clicked(self, token: str, *, ip: str = "", user_agent: str = "",
                     device_type: str = "", os_name: str = "") -> bool:
        """Record a link click. Invariant: CLICKED => OPENED. A click is
        stronger evidence of interaction than a tracking-pixel hit (the pixel
        can be blocked, proxied or cached), so if no open was ever observed
        the click promotes the recipient to opened: opened_at is set to the
        click time and status becomes 'opened'. open_count is NOT bumped for
        that inferred open - it stays a count of real pixel hits, so
        opened_at set with open_count = 0 means "opened, inferred from a
        click". Both first-open and first-click are claimed atomically."""
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("SELECT campaign_id, email FROM recipients WHERE tracking_token = ?", (token,))
        rec = _fetchone_dict(cursor)
        conn.close()
        if not rec:
            return False
        now = _utcnow_iso()
        with _db_lock:
            conn2 = _get_conn()
            c2 = conn2.cursor()
            c2.execute(
                "UPDATE recipients SET clicked_at = ? WHERE tracking_token = ? AND clicked_at IS NULL",
                (now, token),
            )
            first_click = c2.rowcount == 1
            c2.execute(
                "UPDATE recipients SET opened_at = ? WHERE tracking_token = ? AND opened_at IS NULL",
                (now, token),
            )
            inferred_open = c2.rowcount == 1
            c2.execute("""
                UPDATE recipients
                SET status             = 'opened',
                    click_count        = click_count + 1,
                    clicked_device_type= COALESCE(clicked_device_type, ?),
                    clicked_os         = COALESCE(clicked_os, ?),
                    clicked_ip         = COALESCE(clicked_ip, ?),
                    clicked_ua         = COALESCE(clicked_ua, ?),
                    opened_device_type = COALESCE(opened_device_type, ?),
                    opened_os          = COALESCE(opened_os, ?),
                    opened_ip          = COALESCE(opened_ip, ?),
                    opened_ua          = COALESCE(opened_ua, ?)
                WHERE tracking_token = ?
            """, (device_type[:30], os_name[:30], ip[:64], user_agent[:300],
                  device_type[:30], os_name[:30], ip[:64], user_agent[:300],
                  token))
            c2.execute("""
                INSERT INTO events (id, campaign_id, email, event_type, token, occurred_at)
                VALUES (?, ?, ?, 'click', ?, ?)
            """, (str(uuid.uuid4()), rec["campaign_id"], rec["email"], token, now))
            conn2.commit()
            conn2.close()
        if first_click or inferred_open:
            self.update_campaign_stats(
                rec["campaign_id"],
                clicked_delta=1 if first_click else 0,
                opened_delta=1 if inferred_open else 0,
            )
        if first_click:
            self._enrich_geo_async(token, "clicked", ip, user_agent)
        return True

    def mark_submitted(self, token: str, *, ip: str = "", user_agent: str = "",
                       device_type: str = "", os_name: str = "") -> bool:
        """Record that the recipient reached the landing page's final step -
        e.g. entered a mobile number and pressed Continue. This is the
        strongest 'fell for it' signal. Submitting also implies a click and an
        open, so this enforces SUBMITTED => CLICKED => OPENED, promoting both
        if they were never observed. The data the recipient typed is NEVER
        passed in or stored: only the fact of submission, who and when.
        First submit is claimed atomically; later submits bump submit_count."""
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("SELECT campaign_id, email FROM recipients WHERE tracking_token = ?", (token,))
        rec = _fetchone_dict(cursor)
        conn.close()
        if not rec:
            return False
        now = _utcnow_iso()
        with _db_lock:
            conn2 = _get_conn()
            c2 = conn2.cursor()
            c2.execute(
                "UPDATE recipients SET submitted_at = ? WHERE tracking_token = ? AND submitted_at IS NULL",
                (now, token),
            )
            first_submit = c2.rowcount == 1
            c2.execute(
                "UPDATE recipients SET clicked_at = ? WHERE tracking_token = ? AND clicked_at IS NULL",
                (now, token),
            )
            inferred_click = c2.rowcount == 1
            c2.execute(
                "UPDATE recipients SET opened_at = ? WHERE tracking_token = ? AND opened_at IS NULL",
                (now, token),
            )
            inferred_open = c2.rowcount == 1
            # A submit is itself a click-grade interaction. If no click was
            # ever recorded for this recipient (inferred_click), bump
            # click_count too, so the per-recipient "clicked" count (keyed on
            # click_count > 0) stays consistent with the campaign's
            # total_clicked even when the separate click ping never arrives.
            click_bump = "click_count = click_count + 1," if inferred_click else ""
            c2.execute(f"""
                UPDATE recipients
                SET status              = 'opened',
                    submit_count        = submit_count + 1,
                    {click_bump}
                    clicked_device_type = COALESCE(clicked_device_type, ?),
                    clicked_os          = COALESCE(clicked_os, ?),
                    clicked_ip          = COALESCE(clicked_ip, ?),
                    clicked_ua          = COALESCE(clicked_ua, ?)
                WHERE tracking_token = ?
            """, (device_type[:30], os_name[:30], ip[:64], user_agent[:300], token))
            c2.execute("""
                INSERT INTO events (id, campaign_id, email, event_type, token, occurred_at)
                VALUES (?, ?, ?, 'submit', ?, ?)
            """, (str(uuid.uuid4()), rec["campaign_id"], rec["email"], token, now))
            conn2.commit()
            conn2.close()
        if first_submit or inferred_click or inferred_open:
            self.update_campaign_stats(
                rec["campaign_id"],
                submitted_delta=1 if first_submit else 0,
                clicked_delta=1 if inferred_click else 0,
                opened_delta=1 if inferred_open else 0,
            )
        return True

    def get_redirect_url_for_token(self, token: str) -> str:
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT c.redirect_url FROM recipients r
            JOIN campaigns c ON r.campaign_id = c.id
            WHERE r.tracking_token = ?
        """, (token,))
        row = cursor.fetchone()
        conn.close()
        return row[0] if row else ""

    def get_campaign_context_for_token(self, token: str) -> dict:
        """Landing-page context for a recipient token (looked up globally,
        across tenants, since the landing page is public): the campaign's
        redirect URL, owning tenant, and optional training resource link."""
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT c.redirect_url, c.tenant_id, c.training_url FROM recipients r
            JOIN campaigns c ON r.campaign_id = c.id
            WHERE r.tracking_token = ?
        """, (token,))
        row = cursor.fetchone()
        conn.close()
        if not row:
            return {}
        return {"redirect_url": row[0] or "", "tenant_id": row[1] or "default", "training_url": row[2] or ""}

    def mark_sent(self, campaign_id: str, email: str):
        now = _utcnow_iso()
        email_lower = email.strip().lower()
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT send_count FROM recipients WHERE campaign_id = ? AND email = ?",
            (campaign_id, email_lower)
        )
        row = cursor.fetchone()
        conn.close()
        prior_sends = (row[0] if row else 0) or 0
        is_duplicate = prior_sends >= 1
        with _db_lock:
            conn2 = _get_conn()
            c2 = conn2.cursor()
            c2.execute("""
                UPDATE recipients
                SET status = 'sent', sent_at = ?, send_count = send_count + 1
                WHERE campaign_id = ? AND email = ?
            """, (now, campaign_id, email_lower))
            # A campaign has "run" once its first email is actually sent -
            # not when it's merely created or launch is attempted (a launch
            # where every send fails shouldn't count). This row is never
            # deleted with the campaign, so usage can't be lowered by
            # deleting campaigns afterwards. One row per campaign: resends
            # and later sends are no-ops.
            c2.execute("""
                INSERT INTO campaign_runs (campaign_id, tenant_id, campaign_name, first_sent_at)
                SELECT id, tenant_id, name, ? FROM campaigns WHERE id = ?
                ON CONFLICT (campaign_id) DO NOTHING
            """, (now, campaign_id))
            conn2.commit()
            conn2.close()
        self.update_campaign_stats(
            campaign_id,
            sent_delta=1,
            duplicate_delta=(1 if is_duplicate else 0)
        )

    def mark_failed(self, campaign_id: str, email: str, reason: str = "") -> None:
        now = _utcnow_iso()
        with _db_lock:
            conn = _get_conn()
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE recipients SET status = 'failed', failed_at = ?, fail_reason = ?
                WHERE campaign_id = ? AND email = ?
            """, (now, reason[:500], campaign_id, email.strip().lower()))
            cursor.execute(
                "SELECT tracking_token FROM recipients WHERE campaign_id = ? AND email = ?",
                (campaign_id, email.strip().lower())
            )
            row = cursor.fetchone()
            token = row[0] if row else ""
            cursor.execute("""
                INSERT INTO events (id, campaign_id, email, event_type, token, occurred_at)
                VALUES (?, ?, ?, 'fail', ?, ?)
            """, (str(uuid.uuid4()), campaign_id, email.strip().lower(), token, now))
            conn.commit()
            conn.close()
        self.update_campaign_stats(campaign_id, failed_delta=1)

    def clear_duplicate_count(self, campaign_id: str) -> int:
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute("SELECT total_duplicates FROM campaigns WHERE id = ?", (campaign_id,))
        row = cursor.fetchone()
        conn.close()
        dup_count = (row[0] if row else 0) or 0
        if dup_count == 0:
            return 0
        with _db_lock:
            conn2 = _get_conn()
            c2 = conn2.cursor()
            c2.execute(
                "UPDATE recipients SET send_count = CASE WHEN send_count > 1 THEN 1 ELSE send_count END WHERE campaign_id = ?",
                (campaign_id,)
            )
            c2.execute(
                "UPDATE campaigns SET total_duplicates = 0, updated_at = ? WHERE id = ?",
                (_utcnow_iso(), campaign_id)
            )
            conn2.commit()
            conn2.close()
        return dup_count

    def clear_failed_recipients(self, campaign_id: str) -> int:
        conn = _get_conn()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT COUNT(*) FROM recipients WHERE campaign_id = ? AND status = 'failed'",
            (campaign_id,)
        )
        count = cursor.fetchone()[0]
        conn.close()
        if count == 0:
            return 0
        with _db_lock:
            conn2 = _get_conn()
            c2 = conn2.cursor()
            c2.execute("""
                UPDATE recipients
                SET status = 'pending', failed_at = NULL, fail_reason = NULL
                WHERE campaign_id = ? AND status = 'failed'
            """, (campaign_id,))
            c2.execute(
                "DELETE FROM events WHERE campaign_id = ? AND event_type = 'fail'",
                (campaign_id,)
            )
            c2.execute(
                "UPDATE campaigns SET total_failed = 0, updated_at = ? WHERE id = ?",
                (_utcnow_iso(), campaign_id)
            )
            conn2.commit()
            conn2.close()
        return count

    def _tracking_pixel_url(self, token: str) -> str:
        return f"{self._base_url}/api/track/open/{token}"

    # ------------------------------------------------------------------
    # Reports
    # ------------------------------------------------------------------

    def generate_csv_report(self, campaign_id: str) -> str:
        recipients = self.list_recipients(campaign_id)
        output = io.StringIO()
        writer = csv.DictWriter(
            output,
            fieldnames=["email", "phone", "name", "status", "sent_at", "opened_at", "open_count",
                         "clicked_at", "click_count", "submitted_at", "submit_count", "send_count"],
            extrasaction="ignore",
        )
        writer.writeheader()
        # Mask phone numbers in the exported report - the CSV is downloaded
        # from the dashboard just like any other recipient listing.
        masked_rows = []
        for r in recipients:
            row = dict(r)
            if row.get("phone"):
                row["phone"] = mask_phone(row["phone"])
            masked_rows.append(row)
        writer.writerows(masked_rows)
        return output.getvalue()

    def get_dashboard_stats(self, campaign_id: str) -> dict:
        campaign = self.get_campaign(campaign_id)
        if not campaign:
            return {}
        conn = _get_conn()
        cursor = conn.cursor()
        # Single query instead of 6 round-trips
        cursor.execute("""
            SELECT
                COUNT(*)                                                          AS total,
                SUM(CASE WHEN status = 'pending'              THEN 1 ELSE 0 END) AS pending,
                SUM(CASE WHEN status = 'opened'               THEN 1 ELSE 0 END) AS opened,
                SUM(CASE WHEN status IN ('sent','opened')     THEN 1 ELSE 0 END) AS sent,
                SUM(CASE WHEN click_count > 0                 THEN 1 ELSE 0 END) AS clicked,
                SUM(CASE WHEN status = 'failed'               THEN 1 ELSE 0 END) AS failed,
                SUM(CASE WHEN submitted_at IS NOT NULL         THEN 1 ELSE 0 END) AS submitted
            FROM recipients WHERE campaign_id = ?
        """, (campaign_id,))
        row = cursor.fetchone()
        conn.close()
        total     = row[0] or 0
        pending   = row[1] or 0
        opened    = row[2] or 0
        sent      = row[3] or 0
        clicked   = row[4] or 0
        failed    = row[5] or 0
        submitted = row[6] or 0
        return {
            "campaign_id":      campaign_id,
            "name":             campaign["name"],
            "subject":          campaign["subject"],
            "status":           campaign["status"],
            "total":            total,
            "pending":          pending,
            "sent":             sent,
            "opened":           opened,
            "clicked":          clicked,
            "submitted":        submitted,
            "failed":           failed,
            "total_clicked":    campaign.get("total_clicked", 0),
            "total_submitted":  campaign.get("total_submitted", 0),
            "total_failed":     campaign.get("total_failed", 0),
            "total_duplicates": campaign.get("total_duplicates", 0),
            "open_rate":        round(opened / sent * 100, 1) if sent > 0 else 0,
            "click_rate":       round(clicked / sent * 100, 1) if sent > 0 else 0,
            "submit_rate":      round(submitted / sent * 100, 1) if sent > 0 else 0,
            "created_at":       campaign["created_at"],
            # Raw campaign content (for preview + draft editing).
            "body_html":        campaign.get("body_html", ""),
            "sender_name":      campaign.get("sender_name", ""),
            "redirect_url":     campaign.get("redirect_url", ""),
            "training_url":     campaign.get("training_url", ""),
            "email_config_id":  campaign.get("email_config_id"),
        }

    def update_campaign(self, campaign_id: str, fields: dict) -> dict | None:
        """Update editable fields of a DRAFT campaign (content only, not stats).
        Only whitelisted columns are touched, and only while status='draft'."""
        campaign = self.get_campaign(campaign_id)
        if not campaign:
            return None
        if campaign.get("status") != "draft":
            raise ValueError("Only draft campaigns can be edited")
        allowed = {"name", "subject", "body_html", "sender_name", "redirect_url", "training_url", "email_config_id"}
        sets, vals = [], []
        for k, v in fields.items():
            if k in allowed and v is not None:
                sets.append(f"{k} = ?")
                vals.append(v)
        if not sets:
            return campaign
        sets.append("updated_at = ?")
        vals.append(_utcnow_iso())
        vals.extend([campaign_id, self.tenant_id])
        with _db_lock:
            conn = _get_conn()
            cursor = conn.cursor()
            cursor.execute(f"UPDATE campaigns SET {', '.join(sets)} WHERE id = ? AND tenant_id = ?", vals)
            conn.commit()
            conn.close()
        return self.get_campaign(campaign_id)

    def get_engagement_device_stats(self, campaign_id: str) -> dict:
        """Return open/click device and OS breakdown for campaign analytics UI."""
        conn = _get_conn()
        cursor = conn.cursor()

        def _run_group(query: str) -> list[dict]:
            cursor.execute(query, (campaign_id,))
            rows = cursor.fetchall()
            return [{"label": (r[0] or "Unknown"), "count": int(r[1] or 0)} for r in rows]

        open_by_device = _run_group("""
            SELECT COALESCE(NULLIF(opened_device_type, ''), 'Unknown') AS label, COUNT(*) AS c
            FROM recipients
            WHERE campaign_id = ? AND opened_at IS NOT NULL
            GROUP BY COALESCE(NULLIF(opened_device_type, ''), 'Unknown')
            ORDER BY c DESC
        """)
        open_by_os = _run_group("""
            SELECT COALESCE(NULLIF(opened_os, ''), 'Unknown') AS label, COUNT(*) AS c
            FROM recipients
            WHERE campaign_id = ? AND opened_at IS NOT NULL
            GROUP BY COALESCE(NULLIF(opened_os, ''), 'Unknown')
            ORDER BY c DESC
        """)
        click_by_device = _run_group("""
            SELECT COALESCE(NULLIF(clicked_device_type, ''), 'Unknown') AS label, COUNT(*) AS c
            FROM recipients
            WHERE campaign_id = ? AND clicked_at IS NOT NULL
            GROUP BY COALESCE(NULLIF(clicked_device_type, ''), 'Unknown')
            ORDER BY c DESC
        """)
        click_by_os = _run_group("""
            SELECT COALESCE(NULLIF(clicked_os, ''), 'Unknown') AS label, COUNT(*) AS c
            FROM recipients
            WHERE campaign_id = ? AND clicked_at IS NOT NULL
            GROUP BY COALESCE(NULLIF(clicked_os, ''), 'Unknown')
            ORDER BY c DESC
        """)

        conn.close()
        return {
            "open_by_device": open_by_device,
            "open_by_os": open_by_os,
            "click_by_device": click_by_device,
            "click_by_os": click_by_os,
        }

