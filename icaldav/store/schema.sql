-- SQLite schema for icaldav persistent CalendarStore and PrincipalStore
-- Frozen v1 baseline schema; add v2+ changes via _MIGRATIONS in sqlite.py.
-- RFC References:
--   - RFC 4918 / RFC 4791: Collections and calendar object resources.
--   - RFC 6578: WebDAV sync collection tokens and deleted tombstones.
--   - RFC 3744: WebDAV Access Control Protocol / Principal Directory.

CREATE TABLE IF NOT EXISTS collections (
    path TEXT PRIMARY KEY,
    sync_token_counter INTEGER NOT NULL DEFAULT 0,
    min_sync_token INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'calendar' CHECK (kind IN ('calendar', 'collection'))
);

CREATE TABLE IF NOT EXISTS resources (
    path TEXT PRIMARY KEY,
    collection_path TEXT NOT NULL,
    etag TEXT NOT NULL,
    ics_data TEXT NOT NULL,
    uid TEXT,
    token_id INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(collection_path) REFERENCES collections(path) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tombstones (
    collection_path TEXT NOT NULL,
    path TEXT NOT NULL,
    token_id INTEGER NOT NULL,
    deleted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (collection_path, path),
    FOREIGN KEY(collection_path) REFERENCES collections(path) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS principals (
    user_id TEXT PRIMARY KEY,
    principal_path TEXT NOT NULL,
    calendar_home_path TEXT NOT NULL,
    email TEXT NOT NULL,
    display_name TEXT
);

CREATE INDEX IF NOT EXISTS idx_resources_collection_token ON resources(collection_path, token_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_resources_collection_uid ON resources(collection_path, uid);
CREATE INDEX IF NOT EXISTS idx_tombstones_collection_token ON tombstones(collection_path, token_id);
CREATE INDEX IF NOT EXISTS idx_tombstones_collection_deleted_at ON tombstones(collection_path, deleted_at, token_id);
CREATE INDEX IF NOT EXISTS idx_principals_email ON principals(email);
CREATE UNIQUE INDEX IF NOT EXISTS idx_principals_path ON principals(principal_path);

CREATE TABLE IF NOT EXISTS properties (
    path TEXT NOT NULL,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (path, namespace, name)
);

CREATE TABLE IF NOT EXISTS acls (
    path TEXT PRIMARY KEY,
    acl_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS locks (
    token TEXT PRIMARY KEY,
    lock_root TEXT NOT NULL,
    lock_root_href TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('exclusive', 'shared')),
    lock_type TEXT NOT NULL CHECK (lock_type = 'write'),
    depth TEXT NOT NULL CHECK (depth IN ('0', 'infinity')),
    owner_xml TEXT,
    creator_user_id TEXT,
    timeout_seconds INTEGER,
    expires_at REAL,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_locks_lock_root ON locks(lock_root);
CREATE INDEX IF NOT EXISTS idx_locks_expires_at ON locks(expires_at);
