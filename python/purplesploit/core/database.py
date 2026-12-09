"""
Database Layer for PurpleSploit

SQLite-based storage for:
- Module execution history
- Scan results and findings
- Persistent workspaces
- Credential and target storage

Thread-safe implementation using connection pooling and locking.
"""

import sqlite3
import json
import os
import threading
from contextlib import contextmanager
from datetime import datetime
from typing import Dict, List, Any, Optional
from pathlib import Path

from .execution import generate_account_ref


def canonical_data_dir(data_dir: str | Path | None = None) -> Path:
    """Return the one persistent data root used by every operator surface.

    An explicit path wins, followed by ``PURPLESPLOIT_DATA_DIR``.  The default is
    user-scoped and independent of the caller's current working directory so the
    web service, CLI, and TUI cannot silently create separate inventories.
    """
    selected = data_dir if data_dir is not None else os.getenv("PURPLESPLOIT_DATA_DIR")
    if selected:
        return Path(selected).expanduser()
    legacy_root = os.getenv("PURPLESPLOIT_HOME")
    return Path(legacy_root).expanduser() if legacy_root else Path.home() / ".purplesploit"


def canonical_database_path(data_dir: str | Path | None = None) -> Path:
    """Return the canonical framework inventory database path."""
    return canonical_data_dir(data_dir) / "framework.db"


class Database:
    """
    Thread-safe database manager for PurpleSploit.

    Uses a threading lock to ensure safe concurrent access to the SQLite database.
    Each write operation acquires the lock to prevent race conditions.
    """

    def __init__(self, db_path: str = None):
        """
        Initialize database connection.

        Args:
            db_path: Path to SQLite database file
        """
        if db_path is None:
            db_path = str(canonical_database_path())

        # Ensure parent directory exists for custom paths
        db_path_obj = Path(db_path)
        db_path_obj.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

        self.db_path = db_path
        self.conn = None
        self._lock = threading.RLock()  # Reentrant lock for thread safety
        self._local = threading.local()  # Thread-local storage for connections

        # Simple LRU cache for frequently accessed queries
        self._cache = {}
        self._cache_ttl = {}  # Time-to-live for cached items
        self._cache_max_age = 60  # Cache items for 60 seconds

        self._connect()
        self._migrate_database()  # Run migrations before creating tables/indexes
        self._create_tables()

    def _connect(self):
        """Establish database connection."""
        # Use check_same_thread=False to allow async operations across threads
        # Combined with our lock, this ensures thread-safe access
        self.conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            timeout=30.0  # Wait up to 30 seconds for locks
        )
        self.conn.row_factory = sqlite3.Row  # Enable dict-like access
        # Enable WAL mode for better concurrent read performance
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        if self.db_path != ":memory:":
            Path(self.db_path).chmod(0o600)

    @contextmanager
    def _get_cursor(self):
        """
        Context manager for thread-safe cursor access.

        Yields:
            A cursor object with automatic commit/rollback on exit.
        """
        with self._lock:
            cursor = self.conn.cursor()
            try:
                yield cursor
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

    def _create_tables(self):
        """Create database tables if they don't exist."""
        cursor = self.conn.cursor()

        # Module execution history
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS module_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                module_name TEXT NOT NULL,
                module_path TEXT NOT NULL,
                executed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                options TEXT,
                results TEXT,
                success BOOLEAN,
                error_message TEXT
            )
        """)

        # Create indexes for module_history
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_module_history_name
            ON module_history(module_name)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_module_history_executed
            ON module_history(executed_at DESC)
        """)

        # Targets
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT NOT NULL,  -- 'web' or 'network'
                identifier TEXT NOT NULL,  -- IP or URL
                name TEXT,
                metadata TEXT,  -- JSON
                status TEXT DEFAULT 'unverified',  -- 'unverified', 'verified', 'subnet'
                added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(type, identifier)
            )
        """)

        # Create indexes for targets
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_targets_type
            ON targets(type)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_targets_status
            ON targets(status)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_targets_identifier
            ON targets(identifier)
        """)

        # Credentials
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_ref TEXT NOT NULL UNIQUE,
                name TEXT,
                username TEXT NOT NULL,
                password TEXT,
                scope TEXT,
                domain TEXT,
                local_host TEXT,
                dcip TEXT,
                dns TEXT,
                hash TEXT,
                hash_type TEXT,
                metadata TEXT,  -- JSON
                added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_credentials_account_ref
            ON credentials(account_ref)
        """)

        # Small, server-owned UI/runtime state.  Capability drafts contain only
        # public selectors and non-secret parameters; execution results are the
        # broker's already-sanitized public projection.  Keeping this beside the
        # target/credential inventory makes browser refreshes use the same
        # canonical store instead of introducing a client-only state silo.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS operator_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Services detected on targets
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                service TEXT NOT NULL,
                port INTEGER NOT NULL,
                version TEXT,
                detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(target, service, port)
            )
        """)

        # Create indexes for services
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_services_target
            ON services(target)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_services_port
            ON services(port)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_services_service
            ON services(service)
        """)

        # Scan results (nmap, etc.)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_name TEXT NOT NULL,
                target TEXT NOT NULL,
                scan_type TEXT,  -- 'nmap', 'masscan', etc.
                results TEXT,  -- JSON
                file_path TEXT,  -- Path to full results file
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Create indexes for scan_results
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_results_target
            ON scan_results(target)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_results_type
            ON scan_results(scan_type)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_results_created
            ON scan_results(created_at DESC)
        """)

        # Findings/vulnerabilities
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT,  -- 'critical', 'high', 'medium', 'low', 'info'
                description TEXT,
                module_name TEXT,
                evidence TEXT,
                remediation TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Create indexes for findings
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_findings_target
            ON findings(target)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_findings_severity
            ON findings(severity)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_findings_created
            ON findings(created_at DESC)
        """)

        # Workspaces
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS workspaces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_used TIMESTAMP
            )
        """)

        # Module default settings
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS module_defaults (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                module_name TEXT NOT NULL,
                option_name TEXT NOT NULL,
                option_value TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(module_name, option_name)
            )
        """)

        # Create index for module_defaults
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_module_defaults_lookup
            ON module_defaults(module_name, option_name)
        """)

        self.conn.commit()

    def _migrate_database(self):
        """Apply database migrations for schema changes."""
        cursor = self.conn.cursor()

        # Check if tables exist first - if not, skip migrations (they'll be created fresh)
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='targets'")
        if cursor.fetchone():
            # Migration: Add 'status' column to targets table if it doesn't exist
            try:
                cursor.execute("SELECT status FROM targets LIMIT 1")
            except sqlite3.OperationalError:
                # Column doesn't exist, add it
                cursor.execute("""
                    ALTER TABLE targets ADD COLUMN status TEXT DEFAULT 'unverified'
                """)
                self.conn.commit()

        # Check if credentials table exists
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='credentials'")
        if cursor.fetchone():
            # A normal process startup must remain read-only here.  The old
            # migration unconditionally opened a write transaction and issued
            # no-op UPDATEs, so parallel CLI/TUI startups could exhaust the
            # SQLite busy timeout even when the schema was already current.
            current_columns = {
                row["name"] for row in cursor.execute("PRAGMA table_info(credentials)")
            }
            migration_columns = {
                "dcip", "dns", "account_ref", "scope", "local_host", "metadata"
            }
            if migration_columns.issubset(current_columns):
                current_rows = cursor.execute(
                    "SELECT account_ref, username, scope, domain, local_host "
                    "FROM credentials ORDER BY id"
                ).fetchall()
                identities = set()
                migration_needed = False
                for row in current_rows:
                    identity = (
                        row["username"], row["scope"], row["domain"], row["local_host"]
                    )
                    if not row["account_ref"] or identity in identities:
                        migration_needed = True
                        break
                    identities.add(identity)
                if not migration_needed:
                    return

            with self.conn:
                cursor.execute("BEGIN")
                original_columns = {
                    row["name"] for row in cursor.execute("PRAGMA table_info(credentials)")
                }
                columns = set(original_columns)
                for column in (
                    "dcip", "dns", "account_ref", "scope", "local_host", "metadata"
                ):
                    if column not in columns:
                        cursor.execute(f"ALTER TABLE credentials ADD COLUMN {column} TEXT")
                        columns.add(column)

                rows = cursor.execute(
                    "SELECT rowid AS migration_rowid, * FROM credentials ORDER BY id, rowid"
                ).fetchall()
                groups = {}
                for row in rows:
                    identity = (
                        row["username"], row["scope"], row["domain"], row["local_host"]
                    )
                    groups.setdefault(identity, []).append(row)

                candidate_fields = (
                    "name", "password", "hash", "hash_type", "dcip", "dns", "metadata"
                )
                for identity, group in groups.items():
                    kept = group[0]
                    extras = group[1:]
                    if extras:
                        try:
                            kept_metadata = json.loads(kept["metadata"])
                            if not isinstance(kept_metadata, dict):
                                kept_metadata = {}
                        except (TypeError, ValueError):
                            kept_metadata = {}

                        existing = kept_metadata.get("folded_candidates", [])
                        if isinstance(existing, list):
                            folded_candidates = list(existing)
                        else:
                            folded_candidates = [existing]
                        folded_ids = {
                            item.get("original_id")
                            for item in folded_candidates
                            if isinstance(item, dict)
                        }
                        for extra in extras:
                            original_id = extra["id"]
                            if original_id not in folded_ids:
                                candidate = {
                                    field: extra[field]
                                    for field in candidate_fields
                                    if field in original_columns
                                }
                                if "metadata" in candidate:
                                    try:
                                        candidate["metadata"] = json.loads(candidate["metadata"])
                                    except (TypeError, ValueError):
                                        pass
                                candidate["original_id"] = original_id
                                folded_candidates.append(candidate)
                                folded_ids.add(original_id)
                        kept_metadata["folded_candidates"] = folded_candidates
                        cursor.execute(
                            "UPDATE credentials SET metadata = ? WHERE id = ?",
                            (json.dumps(kept_metadata), kept["id"]),
                        )
                        cursor.executemany(
                            "DELETE FROM credentials WHERE id = ?",
                            [(extra["id"],) for extra in extras],
                        )

                    if not kept["account_ref"]:
                        cursor.execute(
                            "UPDATE credentials SET account_ref = ? WHERE id = ?",
                            (generate_account_ref(*identity), kept["id"]),
                        )

    def _invalidate_cache(self, pattern: str = None):
        """
        Invalidate cache entries.

        Args:
            pattern: If provided, only invalidate keys containing this pattern
        """
        if pattern is None:
            self._cache.clear()
            self._cache_ttl.clear()
        else:
            keys_to_delete = [k for k in self._cache.keys() if pattern in k]
            for key in keys_to_delete:
                del self._cache[key]
                if key in self._cache_ttl:
                    del self._cache_ttl[key]

    def _get_cached(self, cache_key: str):
        """
        Get item from cache if not expired.

        Args:
            cache_key: Cache key

        Returns:
            Cached value or None if not found/expired
        """
        if cache_key in self._cache:
            # Check if expired
            if cache_key in self._cache_ttl:
                import time
                if time.time() - self._cache_ttl[cache_key] > self._cache_max_age:
                    # Expired, remove from cache
                    del self._cache[cache_key]
                    del self._cache_ttl[cache_key]
                    return None
            return self._cache[cache_key]
        return None

    def _set_cached(self, cache_key: str, value: Any):
        """
        Set item in cache.

        Args:
            cache_key: Cache key
            value: Value to cache
        """
        import time
        self._cache[cache_key] = value
        self._cache_ttl[cache_key] = time.time()

    def close(self):
        """Close database connection."""
        if self.conn:
            self.conn.close()

    # Module History Methods
    def add_module_execution(self, module_name: str, module_path: str,
                            options: Dict, results: Dict, success: bool,
                            error_message: str = None) -> int:
        """
        Record module execution.

        Args:
            module_name: Module name
            module_path: Module path
            options: Options used
            results: Execution results
            success: Whether execution succeeded
            error_message: Error message if failed

        Returns:
            ID of inserted record
        """
        with self._get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO module_history
                (module_name, module_path, options, results, success, error_message)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                module_name,
                module_path,
                json.dumps(options),
                json.dumps(results),
                success,
                error_message
            ))
            return cursor.lastrowid

    def get_module_history(self, module_name: str = None, limit: int = 100) -> List[Dict]:
        """
        Get module execution history.

        Args:
            module_name: Filter by module name
            limit: Maximum number of records

        Returns:
            List of execution records
        """
        with self._lock:
            cursor = self.conn.cursor()

            if module_name:
                cursor.execute("""
                    SELECT * FROM module_history
                    WHERE module_name = ?
                    ORDER BY executed_at DESC
                    LIMIT ?
                """, (module_name, limit))
            else:
                cursor.execute("""
                    SELECT * FROM module_history
                    ORDER BY executed_at DESC
                    LIMIT ?
                """, (limit,))

            return [dict(row) for row in cursor.fetchall()]

    # Target Methods
    def add_target(self, target_type: str, identifier: str,
                  name: str = None, metadata: Dict = None) -> bool:
        """
        Add a target.

        Args:
            target_type: 'web' or 'network'
            identifier: IP or URL (can be CIDR notation like 192.168.1.0/24)
            name: Optional name
            metadata: Additional metadata

        Returns:
            True if added (False if duplicate)
        """
        try:
            # Determine status: subnet, unverified, or verified
            status = 'unverified'
            if '/' in identifier and target_type == 'network':
                status = 'subnet'

            with self._get_cursor() as cursor:
                cursor.execute("""
                    INSERT INTO targets (type, identifier, name, metadata, status)
                    VALUES (?, ?, ?, ?, ?)
                """, (target_type, identifier, name, json.dumps(metadata or {}), status))

            # Invalidate targets cache
            self._invalidate_cache('targets_')

            return True
        except sqlite3.IntegrityError:
            return False

    def get_targets(self, target_type: str = None, exclude_subnets: bool = False) -> List[Dict]:
        """
        Get all targets.

        Args:
            target_type: Filter by type ('web' or 'network')
            exclude_subnets: If True, exclude targets with status='subnet'

        Returns:
            List of target dictionaries
        """
        # Try cache first for common queries
        cache_key = f"targets_{target_type}_{exclude_subnets}"
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached

        with self._lock:
            cursor = self.conn.cursor()

            if target_type and exclude_subnets:
                cursor.execute("SELECT * FROM targets WHERE type = ? AND status != 'subnet'", (target_type,))
            elif target_type:
                cursor.execute("SELECT * FROM targets WHERE type = ?", (target_type,))
            elif exclude_subnets:
                cursor.execute("SELECT * FROM targets WHERE status != 'subnet'")
            else:
                cursor.execute("SELECT * FROM targets")

            targets = []
            for row in cursor.fetchall():
                target = dict(row)
                target['metadata'] = json.loads(target['metadata'])
                targets.append(target)

            # Cache the result
            self._set_cached(cache_key, targets)

            return targets

    def remove_target(self, identifier: str) -> bool:
        """
        Remove a target.

        Args:
            identifier: IP or URL

        Returns:
            True if removed
        """
        with self._get_cursor() as cursor:
            cursor.execute("DELETE FROM targets WHERE identifier = ?", (identifier,))
            removed = cursor.rowcount > 0
        if removed:
            self._invalidate_cache('targets_')
        return removed

    def update_target(self, identifier: str, *, target_type: str,
                      new_identifier: str, name: str = None,
                      metadata: Dict = None) -> bool:
        """Update one target without changing its database identity."""
        with self._get_cursor() as cursor:
            cursor.execute(
                """UPDATE targets
                   SET type = ?, identifier = ?, name = ?, metadata = ?,
                       status = CASE
                           WHEN ? = 'network' AND instr(?, '/') > 0 THEN 'subnet'
                           WHEN identifier <> ? THEN 'unverified'
                           WHEN status = 'subnet' THEN 'unverified'
                           ELSE status
                       END
                   WHERE identifier = ?""",
                (
                    target_type, new_identifier, name, json.dumps(metadata or {}),
                    target_type, new_identifier, new_identifier, identifier,
                ),
            )
            updated = cursor.rowcount > 0
        if updated:
            self._invalidate_cache('targets_')
        return updated

    def mark_target_verified(self, identifier: str) -> bool:
        """
        Mark a target as verified (responsive to scans).

        Args:
            identifier: IP or URL

        Returns:
            True if updated
        """
        with self._get_cursor() as cursor:
            cursor.execute("UPDATE targets SET status = 'verified' WHERE identifier = ?", (identifier,))
            return cursor.rowcount > 0

    def clear_all_targets(self) -> int:
        """
        Remove all targets from the database.

        Returns:
            Number of targets removed
        """
        with self._get_cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM targets")
            count = cursor.fetchone()[0]
            cursor.execute("DELETE FROM targets")
        self._invalidate_cache('targets_')
        return count

    # Credential Methods
    def add_credential(self, username: str, password: str = None,
                      domain: str = None, dcip: str = None, dns: str = None,
                      hash_value: str = None,
                      hash_type: str = None, name: str = None,
                      metadata: Dict = None, account_ref: str = None,
                      scope: str = None, local_host: str = None) -> int:
        """
        Add a credential set.

        Args:
            username: Username
            password: Password
            domain: Domain
            hash_value: Password hash
            hash_type: Hash type (NTLM, etc.)
            name: Optional name
            metadata: Additional metadata

        Returns:
            ID of inserted record
        """
        if scope not in {None, "local", "domain", "machine"}:
            raise ValueError("credential scope must be 'local', 'domain', 'machine', or None")
        account_ref = account_ref or generate_account_ref(
            username, scope, domain, local_host
        )
        with self._get_cursor() as cursor:
            cursor.execute(
                "SELECT id, account_ref, metadata FROM credentials WHERE account_ref = ?",
                (account_ref,),
            )
            existing = cursor.fetchone()
            if existing is None:
                cursor.execute(
                    """SELECT id, account_ref, metadata FROM credentials
                       WHERE username IS ? AND scope IS ? AND domain IS ? AND local_host IS ?
                       ORDER BY id LIMIT 1""",
                    (username, scope, domain, local_host),
                )
                existing = cursor.fetchone()
            if existing is not None:
                account_ref = existing["account_ref"]
                metadata_value = (
                    existing["metadata"] if metadata is None else json.dumps(metadata)
                )
                cursor.execute(
                    # COALESCE on secret/connection columns so a later low-detail
                    # write (e.g. a username-only enumeration passing password/hash=None)
                    # NEVER erases previously stored credential material for this identity.
                    """UPDATE credentials SET account_ref = ?, username = ?,
                       password = COALESCE(?, password),
                       scope = ?, domain = ?, local_host = ?,
                       dcip = COALESCE(?, dcip), dns = COALESCE(?, dns),
                       hash = COALESCE(?, hash),
                       hash_type = COALESCE(?, hash_type),
                       name = COALESCE(?, name),
                       metadata = ? WHERE id = ?""",
                    (
                        account_ref, username, password, scope, domain, local_host, dcip, dns,
                        hash_value, hash_type, name, metadata_value, existing["id"],
                    ),
                )
                return existing["id"]
            cursor.execute("""
                INSERT INTO credentials
                (account_ref, username, password, scope, domain, local_host,
                 dcip, dns, hash, hash_type, name, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                account_ref, username, password, scope, domain, local_host,
                dcip, dns, hash_value, hash_type, name,
                json.dumps(metadata or {})
            ))
            return cursor.lastrowid

    def get_credentials(self) -> List[Dict]:
        """
        Get all credentials.

        Returns:
            List of credential dictionaries
        """
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("SELECT * FROM credentials ORDER BY id")

            creds = []
            for row in cursor.fetchall():
                cred = dict(row)
                cred['metadata'] = json.loads(cred['metadata'])
                creds.append(cred)

            return creds

    def remove_credential(self, cred_id: int) -> bool:
        """
        Remove a credential.

        Args:
            cred_id: Credential ID

        Returns:
            True if removed
        """
        with self._get_cursor() as cursor:
            cursor.execute("DELETE FROM credentials WHERE id = ?", (cred_id,))
            return cursor.rowcount > 0

    def remove_credential_record(self, username: str, domain: str = None,
                                 name: str = None, account_ref: str = None,
                                 scope: str = None, local_host: str = None) -> bool:
        """Remove one credential using its stable identity fields."""
        with self._get_cursor() as cursor:
            if account_ref:
                cursor.execute("DELETE FROM credentials WHERE account_ref = ?", (account_ref,))
                return cursor.rowcount > 0
            if scope is not None:
                cursor.execute(
                    """DELETE FROM credentials WHERE id = (
                           SELECT id FROM credentials
                           WHERE username IS ? AND scope IS ? AND domain IS ? AND local_host IS ?
                           ORDER BY id LIMIT 1
                       )""",
                    (username, scope, domain, local_host),
                )
                return cursor.rowcount > 0
            cursor.execute(
                """DELETE FROM credentials WHERE id = (
                       SELECT id FROM credentials
                       WHERE (name = ? AND ? IS NOT NULL)
                          OR (username = ? AND domain IS ?)
                       ORDER BY id LIMIT 1
                   )""",
                (name, name, username, domain),
            )
            return cursor.rowcount > 0

    def update_credential_record(self, account_ref: str, values: Dict) -> bool:
        """Update allowlisted fields while retaining a stable account reference.

        Missing secret fields preserve their current values; callers pass an
        explicit ``None`` to clear one. This prevents metadata-only browser edits
        from erasing material that is intentionally never returned by GET.
        """
        allowed = {
            "name", "username", "password", "scope", "domain", "local_host",
            "dcip", "dns", "hash", "hash_type", "metadata",
        }
        updates = {key: value for key, value in values.items() if key in allowed}
        if not updates:
            return False
        if "scope" in updates and updates["scope"] not in {None, "local", "domain", "machine"}:
            raise ValueError("credential scope must be 'local', 'domain', 'machine', or None")
        if "metadata" in updates:
            updates["metadata"] = json.dumps(updates["metadata"] or {})
        assignments = ", ".join(f"{key} = ?" for key in updates)
        with self._get_cursor() as cursor:
            cursor.execute(
                f"UPDATE credentials SET {assignments} WHERE account_ref = ?",
                (*updates.values(), account_ref),
            )
            return cursor.rowcount > 0

    def clear_all_credentials(self) -> int:
        """Remove every stored credential and return the number removed."""
        with self._get_cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM credentials")
            count = cursor.fetchone()[0]
            cursor.execute("DELETE FROM credentials")
        return count

    # Operator state methods
    def get_operator_state(self, key: str, default=None):
        """Return one JSON operator-state value from the canonical database."""
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("SELECT value FROM operator_state WHERE key = ?", (key,))
            row = cursor.fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except (TypeError, ValueError):
            return default

    def set_operator_state(self, key: str, value) -> None:
        """Persist a bounded caller-validated JSON value under ``key``."""
        encoded = json.dumps(value, separators=(",", ":"), sort_keys=True)
        with self._get_cursor() as cursor:
            cursor.execute(
                """INSERT INTO operator_state(key, value, updated_at)
                   VALUES (?, ?, CURRENT_TIMESTAMP)
                   ON CONFLICT(key) DO UPDATE SET
                     value = excluded.value, updated_at = CURRENT_TIMESTAMP""",
                (key, encoded),
            )

    def delete_operator_state(self, key: str) -> bool:
        with self._get_cursor() as cursor:
            cursor.execute("DELETE FROM operator_state WHERE key = ?", (key,))
            return cursor.rowcount > 0

    # Service Methods
    def add_service(self, target: str, service: str, port: int,
                   version: str = None) -> bool:
        """
        Record a detected service.

        Args:
            target: Target IP/hostname
            service: Service name
            port: Port number
            version: Service version

        Returns:
            True if added
        """
        try:
            with self._get_cursor() as cursor:
                cursor.execute("""
                    INSERT INTO services (target, service, port, version)
                    VALUES (?, ?, ?, ?)
                """, (target, service, port, version))

            # Invalidate services cache
            self._invalidate_cache('services_')

            return True
        except sqlite3.IntegrityError:
            # Update version if service already exists
            with self._get_cursor() as cursor:
                cursor.execute("""
                    UPDATE services SET version = ?, detected_at = CURRENT_TIMESTAMP
                    WHERE target = ? AND service = ? AND port = ?
                """, (version, target, service, port))

            # Invalidate services cache
            self._invalidate_cache('services_')

            return True

    def get_services(self, target: str = None) -> List[Dict]:
        """
        Get detected services.

        Args:
            target: Filter by target

        Returns:
            List of service dictionaries
        """
        # Try cache first
        cache_key = f"services_{target}"
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached

        with self._lock:
            cursor = self.conn.cursor()

            if target:
                cursor.execute("SELECT * FROM services WHERE target = ?", (target,))
            else:
                cursor.execute("SELECT * FROM services")

            services = [dict(row) for row in cursor.fetchall()]

            # Cache the result
            self._set_cached(cache_key, services)

            return services

    def get_web_services(self) -> List[Dict]:
        """
        Get all detected web services (http/https).

        Returns:
            List of web service dictionaries with target:port URLs
        """
        with self._lock:
            cursor = self.conn.cursor()

            # Web services and common web ports
            web_services = ('http', 'https', 'http-proxy', 'http-alt', 'ssl/http', 'ssl/https')
            web_ports = (80, 443, 8080, 8443, 8000, 8888, 9090, 3000, 5000, 9000, 8001, 8008, 4443, 8081, 8082, 9443)

            # Get services that are either explicitly web services or on common web ports
            cursor.execute("""
                SELECT DISTINCT target, port, service
                FROM services
                WHERE service IN ({})
                OR port IN ({})
                ORDER BY target, port
            """.format(
                ','.join('?' * len(web_services)),
                ','.join('?' * len(web_ports))
            ), web_services + web_ports)

            web_targets = []
            for row in cursor.fetchall():
                target = row[0]
                port = row[1]
                service = row[2]

                # Determine protocol
                if service in ('https', 'ssl/https') or port in (443, 8443, 4443, 9443):
                    protocol = 'https'
                else:
                    protocol = 'http'

                # Build URL
                if (protocol == 'http' and port == 80) or (protocol == 'https' and port == 443):
                    url = f"{protocol}://{target}"
                else:
                    url = f"{protocol}://{target}:{port}"

                web_targets.append({
                    'target': target,
                    'port': port,
                    'service': service,
                    'protocol': protocol,
                    'url': url
                })

            return web_targets

    def clear_all_services(self) -> int:
        """
        Remove all services from the database.

        Returns:
            Number of services removed
        """
        with self._get_cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM services")
            count = cursor.fetchone()[0]
            cursor.execute("DELETE FROM services")
            return count

    # Scan Results Methods
    def save_scan_results(self, scan_name: str, target: str, scan_type: str,
                         results: Dict, file_path: str = None) -> int:
        """
        Save scan results.

        Args:
            scan_name: Scan name
            target: Target scanned
            scan_type: Type of scan
            results: Results data
            file_path: Path to full results file

        Returns:
            ID of inserted record
        """
        with self._get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO scan_results (scan_name, target, scan_type, results, file_path)
                VALUES (?, ?, ?, ?, ?)
            """, (scan_name, target, scan_type, json.dumps(results), file_path))
            return cursor.lastrowid

    def get_scan_results(self, target: str = None, scan_type: str = None) -> List[Dict]:
        """
        Get scan results.

        Args:
            target: Filter by target
            scan_type: Filter by scan type

        Returns:
            List of scan result dictionaries
        """
        with self._lock:
            cursor = self.conn.cursor()

            query = "SELECT * FROM scan_results WHERE 1=1"
            params = []

            if target:
                query += " AND target = ?"
                params.append(target)
            if scan_type:
                query += " AND scan_type = ?"
                params.append(scan_type)

            query += " ORDER BY created_at DESC"

            cursor.execute(query, params)

            results = []
            for row in cursor.fetchall():
                result = dict(row)
                result['results'] = json.loads(result['results'])
                results.append(result)

            return results

    # Finding Methods
    def add_finding(self, target: str, title: str, severity: str,
                   description: str = None, module_name: str = None,
                   evidence: str = None, remediation: str = None) -> int:
        """
        Add a finding/vulnerability.

        Args:
            target: Target where finding was discovered
            title: Finding title
            severity: Severity level
            description: Detailed description
            module_name: Module that discovered it
            evidence: Evidence/proof
            remediation: Remediation steps

        Returns:
            ID of inserted record
        """
        with self._get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO findings
                (target, title, severity, description, module_name, evidence, remediation)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (target, title, severity, description, module_name, evidence, remediation))
            return cursor.lastrowid

    def get_findings(self, target: str = None, severity: str = None) -> List[Dict]:
        """
        Get findings.

        Args:
            target: Filter by target
            severity: Filter by severity

        Returns:
            List of finding dictionaries
        """
        with self._lock:
            cursor = self.conn.cursor()

            query = "SELECT * FROM findings WHERE 1=1"
            params = []

            if target:
                query += " AND target = ?"
                params.append(target)
            if severity:
                query += " AND severity = ?"
                params.append(severity)

            query += " ORDER BY created_at DESC"

            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

    # Module Defaults Methods
    def set_module_default(self, module_name: str, option_name: str, option_value: str) -> bool:
        """
        Set a default value for a module option.

        Args:
            module_name: Name of the module (e.g., 'nmap')
            option_name: Name of the option (e.g., 'SCAN_TYPE')
            option_value: Default value to set

        Returns:
            True if set successfully
        """
        try:
            with self._get_cursor() as cursor:
                cursor.execute("""
                    INSERT INTO module_defaults (module_name, option_name, option_value)
                    VALUES (?, ?, ?)
                    ON CONFLICT(module_name, option_name)
                    DO UPDATE SET option_value = ?, updated_at = CURRENT_TIMESTAMP
                """, (module_name, option_name, option_value, option_value))
            return True
        except Exception as e:
            print(f"Error setting module default: {e}")
            return False

    def get_module_default(self, module_name: str, option_name: str) -> Optional[str]:
        """
        Get a default value for a module option.

        Args:
            module_name: Name of the module
            option_name: Name of the option

        Returns:
            Default value if found, None otherwise
        """
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("""
                SELECT option_value FROM module_defaults
                WHERE module_name = ? AND option_name = ?
            """, (module_name, option_name))

            row = cursor.fetchone()
            return row['option_value'] if row else None

    def get_module_defaults(self, module_name: str) -> Dict[str, str]:
        """
        Get all default values for a module.

        Args:
            module_name: Name of the module

        Returns:
            Dictionary of option_name -> option_value
        """
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("""
                SELECT option_name, option_value FROM module_defaults
                WHERE module_name = ?
            """, (module_name,))

            return {row['option_name']: row['option_value'] for row in cursor.fetchall()}

    def delete_module_default(self, module_name: str, option_name: str) -> bool:
        """
        Delete a default value for a module option.

        Args:
            module_name: Name of the module
            option_name: Name of the option

        Returns:
            True if deleted
        """
        with self._get_cursor() as cursor:
            cursor.execute("""
                DELETE FROM module_defaults
                WHERE module_name = ? AND option_name = ?
            """, (module_name, option_name))
            return cursor.rowcount > 0

    def delete_all_module_defaults(self, module_name: str) -> bool:
        """
        Delete all default values for a module.

        Args:
            module_name: Name of the module

        Returns:
            True if any were deleted
        """
        with self._get_cursor() as cursor:
            cursor.execute("""
                DELETE FROM module_defaults WHERE module_name = ?
            """, (module_name,))
            return cursor.rowcount > 0
