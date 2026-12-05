"""Typed local failures for MC2 durable response CAS.

MC2's failure vocabulary is deliberately small. Every failure is **local storage state**: it
describes this process's relationship to a private local database. None of them carries authority.
None is a Core verdict. None is evidence, an observation, a receipt, or an authorization.

The store is **private local state**. A store failure must never be read as a fact about the model,
the provider, the task, or the run.
"""

from __future__ import annotations

__all__ = [
    "StoreError",
    "StoreUnavailable",
    "StoreFormatIncompatible",
    "StoreCorruption",
    "EntryInvalid",
    "EntryDigestMismatch",
    "KeyConflict",
    "CacheabilityRefused",
    "StoreLocationRefused",
]


class StoreError(Exception):
    """Base class for every MC2 local storage failure.

    Not authority. Not a Core verdict. A refusal is a value, never a silent fallback and never a
    "probably fine" success.
    """

    code: str = "STORE_ERROR"

    def __init__(self, message: str, *, detail: str = "") -> None:
        super().__init__(message)
        self.message = message
        #: Bounded, non-secret local context. Never cached response text.
        self.detail = detail

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "detail": self.detail}


class StoreUnavailable(StoreError):
    """The store could not be opened or a storage operation failed at the driver level.

    Wraps the underlying `sqlite3` failure so no raw driver exception crosses the public API.
    """

    code = "STORE_UNAVAILABLE"


class StoreFormatIncompatible(StoreError):
    """The database declares a store format this build cannot interpret.

    `STORE_FORMAT_VERSION` is a **physical** storage revision, distinct from
    `CacheContractEpoch` (a semantic one). A newer format is refused, never silently migrated and
    never recreated over existing data.
    """

    code = "STORE_FORMAT_INCOMPATIBLE"


class StoreCorruption(StoreError):
    """The database is unreadable or structurally inconsistent.

    **Never reported as an empty store.** A corrupt file is not a cache MISS: treating it as one
    would silently discard every entry it might still have held.
    """

    code = "STORE_CORRUPTION"


class EntryInvalid(StoreError):
    """A durable entry is not a valid `zonghe-model-cache-entry/1` document."""

    code = "ENTRY_INVALID"


class EntryDigestMismatch(StoreError):
    """Stored bytes do not hash to the digest that names them.

    A content-addressed store cannot "repair" this by overwriting: the name and the content
    contradict each other, and either could be the damaged one.
    """

    code = "ENTRY_DIGEST_MISMATCH"


class KeyConflict(StoreError):
    """One exact request key already maps to a *different* durable entry.

    This is **not** corruption. Two legitimate provider calls for the same exact request may return
    two different terminal responses. The first committed mapping is immutable; the store refuses to
    overwrite it. Last-writer-wins is deliberately not implemented.
    """

    code = "KEY_CONFLICT"


class CacheabilityRefused(StoreError):
    """The response class is not durable-storable under the frozen cacheability matrix.

    Includes `TOOL_CALL` (D5: executable arguments are not durably reconstructable) and every
    non-terminal or non-completed class. A caller asserting "this is cacheable" is not authority.
    """

    code = "CACHEABILITY_REFUSED"


class StoreLocationRefused(StoreError):
    """The requested store path is not an acceptable location for a private cache database.

    Refused when the path sits inside the Runtime or Core checkout, or inside the workspace being
    qualified -- a location where model-influenced code could reach the cache database.
    """

    code = "STORE_LOCATION_REFUSED"
