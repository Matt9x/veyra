"""Host declarations for bounded public-check diagnostics; disabled when absent.

These values describe a purpose-specific policy, not an artifact capability or a
task authority. Admission must separately match the real check, protected source,
run binding and resource permissions before any diagnostic can be read.
"""
import hashlib
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, field_validator, model_validator


class _PolicyModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class NativeRepairCheckerResource(_PolicyModel):
    path: StrictStr = Field(min_length=1, max_length=512)
    sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")

    @field_validator("path")
    @classmethod
    def relative_file(cls, value):
        if (value != value.strip() or "\\" in value or ":" in value or "\x00" in value
                or any(part in ("", ".", "..") for part in value.split("/"))):
            raise ValueError("REPAIR_CHECKER_PATH_INVALID")
        return value


class NativeRepairAllowedCheck(_PolicyModel):
    check_id: StrictStr = Field(min_length=1, max_length=256)
    check_contract_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    checker_resources: list[NativeRepairCheckerResource] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def unique_resources(self):
        paths = [resource.path.casefold() for resource in self.checker_resources]
        if len(set(paths)) != len(paths):
            raise ValueError("REPAIR_CHECKER_RESOURCE_DUPLICATE")
        return self


class NativeRepairDiagnosticPolicy(_PolicyModel):
    version: StrictInt = Field(ge=1, le=1)
    purpose: Literal["public_repair_v1"]
    allowed_checks: list[NativeRepairAllowedCheck] = Field(min_length=1, max_length=64)
    max_page_bytes: StrictInt = Field(ge=1, le=1024)
    max_pages_per_evidence: StrictInt = Field(ge=1, le=8)
    max_bytes_per_evidence: StrictInt = Field(ge=1, le=8192)
    max_bytes_per_run: StrictInt = Field(ge=1, le=32768)

    @model_validator(mode="after")
    def unique_checks(self):
        identities = [check.check_id for check in self.allowed_checks]
        if len(set(identities)) != len(identities):
            raise ValueError("REPAIR_CHECK_DUPLICATE")
        return self


class NativeRepairPolicy(_PolicyModel):
    version: StrictInt = Field(ge=1, le=1)
    mode: Literal["model_coding_nonphase"]
    diagnostics: NativeRepairDiagnosticPolicy


def repair_policy_digest(policy: NativeRepairPolicy | None) -> str | None:
    """Hash the exact strict declaration; None remains explicitly disabled."""
    if policy is None:
        return None
    raw = json.dumps(policy.model_dump(mode="json"), ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
