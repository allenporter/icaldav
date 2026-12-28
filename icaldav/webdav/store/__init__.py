"""WebDAV storage contracts, value objects, stores, and standalone sidecars."""

from icaldav.webdav.store.directory import DirectoryStore
from icaldav.webdav.store.memory_sidecars import (
    MemoryAclStore,
    MemoryLockStore,
    MemoryPropertyStore,
    MemorySyncStore,
)
from icaldav.webdav.store.principals import (
    WebDavPrincipal,
    WebDavPrincipalStore,
    default_webdav_principal,
)
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    WebDavStorage,
    WebDavStore,
)
from icaldav.webdav.store.sqlite import MemoryStore, SQLiteStore
from icaldav.webdav.store.sqlite_principals import (
    MemoryPrincipalStore,
    SQLitePrincipalStore,
)
from icaldav.webdav.store.sqlite_sidecars import (
    SQLiteAclStore,
    SQLiteLockStore,
    SQLitePropertyStore,
)
from icaldav.webdav.store.sqlite_sync_sidecar import SQLiteSyncStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    InvalidSyncTokenError,
    LockConflictError,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    SyncDelta,
    SyncLimitError,
    SyncToken,
)

__all__ = [
    "AclStore",
    "CollectionMeta",
    "CollectionPath",
    "DirectoryStore",
    "InvalidSyncTokenError",
    "LockConflictError",
    "LockRecord",
    "LockStore",
    "MemoryAclStore",
    "MemoryLockStore",
    "MemoryPrincipalStore",
    "MemoryPropertyStore",
    "MemoryStore",
    "MemorySyncStore",
    "NewLock",
    "PropertyStore",
    "PropertyTag",
    "ResourceMeta",
    "ResourcePath",
    "SQLiteAclStore",
    "SQLiteLockStore",
    "SQLitePrincipalStore",
    "SQLitePropertyStore",
    "SQLiteStore",
    "SQLiteSyncStore",
    "SyncDelta",
    "SyncLimitError",
    "SyncStore",
    "SyncToken",
    "WebDavPrincipal",
    "WebDavPrincipalStore",
    "WebDavStorage",
    "WebDavStore",
    "default_webdav_principal",
]
