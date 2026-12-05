"""Local provider credential storage backed by Windows Credential Manager."""

from __future__ import annotations

import ctypes
import os
import re
from ctypes import wintypes
from typing import Protocol

from zonghe_runtime.runtime.providers import (
    ProviderFailure,
    ProviderFailureKind,
    ProviderSpec,
)


_CREDENTIAL_LIMIT = 2048

#: Providers are user-defined (owner decision 2026-10-04), so membership in a frozen catalogue
#: can no longer gate a target name. The id doubles as a Credential Manager target suffix, so a
#: conservative slug format is the gate: no separators that could escape the target namespace.
_PROVIDER_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


class CredentialStoreError(RuntimeError):
    def __init__(self, message: str, *, code: str) -> None:
        self.code = code
        super().__init__(message)


class CredentialStore(Protocol):
    def configured(self, provider_id: str) -> bool: ...

    def save(self, provider_id: str, secret: str) -> None: ...

    def resolve(self, spec: ProviderSpec) -> str: ...

    def delete(self, provider_id: str) -> bool: ...


class _CredentialApi(Protocol):
    def write(self, target: str, blob: bytes) -> None: ...

    def read(self, target: str) -> bytes | None: ...

    def delete(self, target: str) -> bool: ...


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _CREDENTIAL_ATTRIBUTEW(ctypes.Structure):
    _fields_ = [
        ("Keyword", wintypes.LPWSTR),
        ("Flags", wintypes.DWORD),
        ("ValueSize", wintypes.DWORD),
        ("Value", ctypes.POINTER(wintypes.BYTE)),
    ]


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", _FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(wintypes.BYTE)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.POINTER(_CREDENTIAL_ATTRIBUTEW)),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_LOCAL_MACHINE = 2
_ERROR_NOT_FOUND = 1168


class _WindowsCredentialApi:
    def __init__(self) -> None:
        if os.name != "nt":
            raise CredentialStoreError(
                "Windows Credential Manager is unavailable on this platform",
                code="storage_unavailable",
            )
        try:
            self._advapi32 = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
        except OSError:
            raise CredentialStoreError(
                "Windows Credential Manager API is unavailable",
                code="storage_unavailable",
            ) from None

        self._advapi32.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
        self._advapi32.CredWriteW.restype = wintypes.BOOL
        self._advapi32.CredReadW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(_CREDENTIALW)),
        ]
        self._advapi32.CredReadW.restype = wintypes.BOOL
        self._advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
        self._advapi32.CredDeleteW.restype = wintypes.BOOL
        self._advapi32.CredFree.argtypes = [ctypes.c_void_p]
        self._advapi32.CredFree.restype = None

    @staticmethod
    def _raise_win32_error(operation: str, error_code: int) -> None:
        raise CredentialStoreError(
            f"{operation} failed (Win32 error {error_code})",
            code=str(error_code),
        )

    def write(self, target: str, blob: bytes) -> None:
        blob_buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        credential = _CREDENTIALW()
        credential.Type = _CRED_TYPE_GENERIC
        credential.TargetName = target
        credential.CredentialBlobSize = len(blob)
        credential.CredentialBlob = ctypes.cast(blob_buffer, ctypes.POINTER(wintypes.BYTE))
        credential.Persist = _CRED_PERSIST_LOCAL_MACHINE
        credential.UserName = "Zonghe"
        if not self._advapi32.CredWriteW(ctypes.byref(credential), 0):
            self._raise_win32_error("write", ctypes.get_last_error())

    def read(self, target: str) -> bytes | None:
        credential_pointer = ctypes.POINTER(_CREDENTIALW)()
        if not self._advapi32.CredReadW(
            target,
            _CRED_TYPE_GENERIC,
            0,
            ctypes.byref(credential_pointer),
        ):
            error_code = ctypes.get_last_error()
            if error_code == _ERROR_NOT_FOUND:
                return None
            self._raise_win32_error("read", error_code)

        try:
            credential = credential_pointer.contents
            return ctypes.string_at(credential.CredentialBlob, credential.CredentialBlobSize)
        finally:
            self._advapi32.CredFree(ctypes.cast(credential_pointer, ctypes.c_void_p))

    def delete(self, target: str) -> bool:
        if self._advapi32.CredDeleteW(target, _CRED_TYPE_GENERIC, 0):
            return True
        error_code = ctypes.get_last_error()
        if error_code == _ERROR_NOT_FOUND:
            return False
        self._raise_win32_error("delete", error_code)


def _provider_target(target_prefix: str, provider_id: str) -> str:
    if not _PROVIDER_ID_PATTERN.match(provider_id or ""):
        raise CredentialStoreError(
            "provider id is invalid",
            code="INVALID_PROVIDER",
        )
    return f"{target_prefix.rstrip('/')}/{provider_id}"


def _encode_secret(secret: str) -> bytes:
    if not isinstance(secret, str) or not secret or secret != secret.strip():
        raise CredentialStoreError("credential value is invalid", code="invalid_value")
    try:
        blob = secret.encode("utf-8")
    except UnicodeEncodeError:
        raise CredentialStoreError(
            "credential value is not valid UTF-8",
            code="invalid_value",
        ) from None
    if len(blob) > _CREDENTIAL_LIMIT:
        raise CredentialStoreError("credential value exceeds 2048 UTF-8 bytes", code="invalid_value")
    return blob


class WindowsCredentialStore:
    def __init__(
        self,
        *,
        api: _CredentialApi | None = None,
        target_prefix: str = "Zonghe/provider",
    ) -> None:
        self._api = _WindowsCredentialApi() if api is None else api
        self._target_prefix = target_prefix

    def configured(self, provider_id: str) -> bool:
        return self._api.read(_provider_target(self._target_prefix, provider_id)) is not None

    def save(self, provider_id: str, secret: str) -> None:
        target = _provider_target(self._target_prefix, provider_id)
        blob = _encode_secret(secret)
        self._api.write(target, blob)

    def resolve(self, spec: ProviderSpec) -> str:
        blob = self._api.read(_provider_target(self._target_prefix, spec.provider_id))
        if blob is None:
            raise ProviderFailure(
                "credential is not configured",
                kind=ProviderFailureKind.MISSING_CREDENTIAL,
                provider_id=spec.provider_id,
            )
        try:
            secret = blob.decode("utf-8")
        except UnicodeDecodeError:
            raise CredentialStoreError("stored credential is not valid UTF-8", code="invalid_stored_value") from None
        if not secret or secret != secret.strip() or len(blob) > _CREDENTIAL_LIMIT:
            raise CredentialStoreError("stored credential is invalid", code="invalid_stored_value")
        return secret

    def delete(self, provider_id: str) -> bool:
        return self._api.delete(_provider_target(self._target_prefix, provider_id))
