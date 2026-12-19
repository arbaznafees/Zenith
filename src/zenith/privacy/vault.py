"""Token vaults for zenith.privacy (in-memory and Fernet-encrypted SQLite).

Security properties enforced:
- Tenant and purpose isolation: tokens created for one tenant/purpose cannot be restored by another.
- EncryptedFileVault never stores or indexes plaintext; lookups use keyed HMAC-SHA256 digests
  and values are encrypted with Fernet (AES-CBC + HMAC-SHA256).
- Wrong key or expired TTL fails closed by returning None.
- Note: InMemoryVault stores plaintext in process memory for the lifetime of the process/TTL.
"""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, Optional, Protocol, Tuple, Union


class Vault(Protocol):
    """Protocol for tokenisation vaults."""

    def put(self, tenant: str, purpose: str, entity: str, value: str) -> str:
        """Store `value` and return a deterministic session token `[ENTITY_N]`."""
        ...

    def get(self, tenant: str, purpose: str, token: str) -> Optional[str]:
        """Retrieve the original value for `token` if tenant, purpose, and TTL match."""
        ...

    def has_token(self, tenant: str, token: str) -> bool:
        """Return True iff `token` exists in `tenant`'s vault (used for TOKEN_SPOOF detection)."""
        ...

    def delete_tenant(self, tenant: str) -> None:
        """Erase all stored entries for `tenant`."""
        ...


class InMemoryVault:
    """Thread-safe in-memory token vault (plaintext lives in process memory)."""

    def __init__(self, ttl_seconds: Optional[float] = None) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        # (tenant, purpose, entity, value) -> token
        self._val_to_tok: Dict[Tuple[str, str, str, str], str] = {}
        # (tenant, purpose, token) -> (value, expires_at)
        self._tok_to_val: Dict[Tuple[str, str, str], Tuple[str, Optional[float]]] = {}
        # (tenant, entity) -> counter
        self._counters: Dict[Tuple[str, str], int] = defaultdict(int)
        # tenant -> set of tokens
        self._tenant_tokens: Dict[str, set[str]] = defaultdict(set)

    def put(self, tenant: str, purpose: str, entity: str, value: str) -> str:
        now = time.time()
        with self._lock:
            vkey = (tenant, purpose, entity, value)
            existing = self._val_to_tok.get(vkey)
            if existing is not None:
                entry = self._tok_to_val.get((tenant, purpose, existing))
                if entry is not None and (entry[1] is None or entry[1] > now):
                    return existing

            self._counters[(tenant, entity)] += 1
            idx = self._counters[(tenant, entity)]
            token = f"[{entity}_{idx}]"
            expires_at = (now + self._ttl) if self._ttl is not None else None
            self._val_to_tok[vkey] = token
            self._tok_to_val[(tenant, purpose, token)] = (value, expires_at)
            self._tenant_tokens[tenant].add(token)
            return token

    def get(self, tenant: str, purpose: str, token: str) -> Optional[str]:
        now = time.time()
        with self._lock:
            entry = self._tok_to_val.get((tenant, purpose, token))
            if entry is None:
                return None
            val, expires_at = entry
            if expires_at is not None and expires_at <= now:
                return None
            return val

    def has_token(self, tenant: str, token: str) -> bool:
        with self._lock:
            return token in self._tenant_tokens.get(tenant, set())

    def delete_tenant(self, tenant: str) -> None:
        with self._lock:
            for k4 in [k for k in self._val_to_tok if k[0] == tenant]:
                del self._val_to_tok[k4]
            for k3 in [k for k in self._tok_to_val if k[0] == tenant]:
                del self._tok_to_val[k3]
            for k2 in [k for k in self._counters if k[0] == tenant]:
                del self._counters[k2]
            self._tenant_tokens.pop(tenant, None)


class EncryptedFileVault:
    """SQLite-backed Fernet-encrypted token vault (requires `cryptography`).

    Plaintext values are never stored or indexed: lookups use keyed HMAC-SHA256 digests
    and stored payloads are encrypted with Fernet. Wrong keys or expired TTLs fail closed.
    """

    def __init__(
        self,
        path: Union[str, Path],
        key: Union[str, bytes],
        ttl_seconds: Optional[float] = None,
    ) -> None:
        try:
            from cryptography.fernet import Fernet
        except ImportError as e:
            raise ImportError(
                "EncryptedFileVault requires 'cryptography'. Install with: pip install zenith-ai[crypto]"
            ) from e

        self._path = Path(path)
        self._key_bytes = key.encode("utf-8") if isinstance(key, str) else key
        self._fernet = Fernet(self._key_bytes)
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(str(self._path), timeout=5.0)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vault_entries (
                    tenant TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    entity TEXT NOT NULL,
                    token TEXT NOT NULL,
                    value_hmac TEXT NOT NULL,
                    ciphertext BLOB NOT NULL,
                    expires_at REAL,
                    PRIMARY KEY (tenant, token)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vault_lookup ON vault_entries(tenant, purpose, entity, value_hmac)"
            )
            conn.commit()

    def _hmac_lookup(self, tenant: str, purpose: str, entity: str, value: str) -> str:
        msg = f"{tenant}\0{purpose}\0{entity}\0{value}".encode("utf-8")
        return hmac.new(self._key_bytes, msg, hashlib.sha256).hexdigest()

    def put(self, tenant: str, purpose: str, entity: str, value: str) -> str:
        now = time.time()
        val_hmac = self._hmac_lookup(tenant, purpose, entity, value)
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT token, expires_at FROM vault_entries "
                    "WHERE tenant = ? AND purpose = ? AND entity = ? AND value_hmac = ?",
                    (tenant, purpose, entity, val_hmac),
                ).fetchone()
                if row is not None and (row[1] is None or float(row[1]) > now):
                    return str(row[0])

                count_row = conn.execute(
                    "SELECT COUNT(*) FROM vault_entries WHERE tenant = ? AND entity = ?",
                    (tenant, entity),
                ).fetchone()
                next_idx = (int(count_row[0]) if count_row else 0) + 1
                token = f"[{entity}_{next_idx}]"
                ciphertext = self._fernet.encrypt(value.encode("utf-8"))
                expires_at = (now + self._ttl) if self._ttl is not None else None
                conn.execute(
                    "INSERT OR REPLACE INTO vault_entries "
                    "(tenant, purpose, entity, token, value_hmac, ciphertext, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (tenant, purpose, entity, token, val_hmac, ciphertext, expires_at),
                )
                conn.commit()
                return token

    def get(self, tenant: str, purpose: str, token: str) -> Optional[str]:
        now = time.time()
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT ciphertext, expires_at FROM vault_entries "
                    "WHERE tenant = ? AND purpose = ? AND token = ?",
                    (tenant, purpose, token),
                ).fetchone()
                if row is None:
                    return None
                ciphertext, expires_at = row[0], row[1]
                if expires_at is not None and float(expires_at) <= now:
                    return None
                try:
                    return self._fernet.decrypt(bytes(ciphertext)).decode("utf-8")
                except Exception:
                    return None

    def has_token(self, tenant: str, token: str) -> bool:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT 1 FROM vault_entries WHERE tenant = ? AND token = ?",
                    (tenant, token),
                ).fetchone()
                return row is not None

    def delete_tenant(self, tenant: str) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM vault_entries WHERE tenant = ?", (tenant,))
                conn.commit()
