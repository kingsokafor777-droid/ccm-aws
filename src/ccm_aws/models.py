"""Strict versioned contracts for offline AWS collection snapshots and normalized facts."""

from __future__ import annotations

import re
from collections.abc import Mapping
from enum import Enum
from typing import Annotated, Any, Final, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from .canonical import CanonicalizationError, canonical_json, require_digest, sha256_digest

AWS_SCHEMA_VERSION: Final = "ccm.aws/v1"
ACCOUNT_PATTERN = re.compile(r"^\d{12}$")
ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
SEMVER_PATTERN = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
UTC_TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
SENSITIVE_KEYS = frozenset(
    {
        "accesskey",
        "accesskeyid",
        "secretaccesskey",
        "sessiontoken",
        "privatekey",
        "password",
    }
)

StableId = Annotated[str, StringConstraints(pattern=ID_PATTERN.pattern)]
AccountId = Annotated[str, StringConstraints(pattern=ACCOUNT_PATTERN.pattern)]
NonEmpty = Annotated[str, StringConstraints(min_length=1, max_length=2048)]
SemanticVersion = Annotated[str, StringConstraints(pattern=SEMVER_PATTERN.pattern)]
UTCDateTime = Annotated[str, StringConstraints(pattern=UTC_TIMESTAMP_PATTERN.pattern)]


class StrictModel(BaseModel):
    """Shared fail-closed configuration for every public collection record."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class SnapshotScope(str, Enum):
    GLOBAL = "global"
    REGIONAL = "regional"


class CollectionState(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class CollectionReadiness(str, Enum):
    READY = "ready"
    DEGRADED = "degraded"


class AWSObservationSource(str, Enum):
    IAM_USERS = "iam_users"
    IAM_MFA_DEVICES = "iam_mfa_devices"
    S3_BUCKETS = "s3_buckets"
    S3_DEFAULT_ENCRYPTION = "s3_default_encryption"
    S3_PUBLIC_ACCESS_BLOCK = "s3_public_access_block"
    S3_VERSIONING = "s3_versioning"
    CLOUDTRAIL_TRAILS = "cloudtrail_trails"
    CLOUDTRAIL_STATUS = "cloudtrail_status"
    CONFIG_RECORDERS = "config_recorders"
    CONFIG_RECORDER_STATUS = "config_recorder_status"
    KMS_KEYS = "kms_keys"
    KMS_KEY_METADATA = "kms_key_metadata"
    KMS_KEY_ROTATION = "kms_key_rotation"
    VPCS = "vpcs"
    SECURITY_GROUPS = "security_groups"
    NETWORK_ACLS = "network_acls"
    FLOW_LOGS = "flow_logs"
    VPC_ENDPOINTS = "vpc_endpoints"


def _assert_safe_payload(value: Any) -> None:
    try:
        canonical_json(value)
    except CanonicalizationError as exc:
        raise ValueError(str(exc)) from exc
    if isinstance(value, Mapping):
        for key, child in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", key.lower()) if isinstance(key, str) else ""
            if normalized in SENSITIVE_KEYS:
                message = f"sensitive key '{key}' is forbidden in snapshots and normalized facts"
                raise ValueError(message)
            _assert_safe_payload(child)
    elif isinstance(value, list):
        for child in value:
            _assert_safe_payload(child)


class SourceSnapshot(StrictModel):
    """One caller-supplied, self-sealing API snapshot with an explicit coverage state."""

    schema_version: Literal["ccm.aws/v1"] = AWS_SCHEMA_VERSION
    source: AWSObservationSource
    account_id: AccountId
    scope: SnapshotScope
    region: str | None = Field(default=None, min_length=1, max_length=64)
    observed_at: UTCDateTime
    api_version: NonEmpty
    collection_state: CollectionState
    page_count: int = Field(ge=0, le=100_000)
    next_token_present: bool = False
    status_reason: str | None = Field(default=None, min_length=1, max_length=512)
    payload: dict[str, Any] = Field(json_schema_extra={"additionalProperties": True})
    content_hash: str | None = None

    @field_validator("payload")
    @classmethod
    def _validate_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        _assert_safe_payload(value)
        return value

    @field_validator("content_hash")
    @classmethod
    def _validate_hash(cls, value: str | None) -> str | None:
        return None if value is None else require_digest(value)

    @model_validator(mode="after")
    def _validate_scope_and_status(self) -> SourceSnapshot:
        if (self.scope == SnapshotScope.GLOBAL) != (self.region is None):
            raise ValueError("global snapshots omit region and regional snapshots require region")
        if self.collection_state == CollectionState.COMPLETE:
            if self.next_token_present or self.status_reason is not None:
                raise ValueError("complete snapshots cannot report a next token or status reason")
        elif self.status_reason is None:
            raise ValueError("non-complete snapshots require a status reason")
        if self.collection_state == CollectionState.PARTIAL and self.page_count == 0:
            raise ValueError("partial snapshots require one or more observed pages")
        return self

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"content_hash"}, exclude_none=True)

    def seal(self) -> SourceSnapshot:
        return self.model_copy(update={"content_hash": sha256_digest(self.hash_projection())})

    def verify_integrity(self) -> bool:
        return self.content_hash is not None and self.content_hash == sha256_digest(
            self.hash_projection()
        )


class CollectionBundle(StrictModel):
    """An account/scope collection unit whose expected source coverage is explicit."""

    schema_version: Literal["ccm.aws/v1"] = AWS_SCHEMA_VERSION
    collection_id: StableId
    account_id: AccountId
    collector_version: SemanticVersion
    collected_at: UTCDateTime
    expected_sources: tuple[AWSObservationSource, ...]
    snapshots: tuple[SourceSnapshot, ...]
    content_hash: str | None = None

    @field_validator("content_hash")
    @classmethod
    def _validate_hash(cls, value: str | None) -> str | None:
        return None if value is None else require_digest(value)

    @model_validator(mode="after")
    def _validate_snapshot_coverage(self) -> CollectionBundle:
        if not self.expected_sources:
            raise ValueError("a collection bundle requires one or more expected sources")
        expected = tuple(source.value for source in self.expected_sources)
        observed = tuple(snapshot.source.value for snapshot in self.snapshots)
        if len(set(expected)) != len(expected):
            raise ValueError("expected sources must not repeat")
        if len(set(observed)) != len(observed):
            raise ValueError("bundle snapshots must not repeat a source")
        if set(expected) != set(observed):
            raise ValueError("bundle snapshots must exactly match expected source coverage")
        if any(snapshot.account_id != self.account_id for snapshot in self.snapshots):
            raise ValueError("all snapshots must belong to the bundle account")
        return self

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"content_hash"}, exclude_none=True)

    def seal(self) -> CollectionBundle:
        if not all(snapshot.verify_integrity() for snapshot in self.snapshots):
            raise ValueError("every bundle snapshot must be sealed and integrity-valid")
        return self.model_copy(update={"content_hash": sha256_digest(self.hash_projection())})

    def verify_integrity(self) -> bool:
        return self.content_hash is not None and self.content_hash == sha256_digest(
            self.hash_projection()
        )


class SourceCoverage(StrictModel):
    source: AWSObservationSource
    scope: SnapshotScope
    region: str | None = Field(default=None, min_length=1, max_length=64)
    collection_state: CollectionState
    source_hash: str
    status_reason: str | None = Field(default=None, min_length=1, max_length=512)

    @field_validator("source_hash")
    @classmethod
    def _validate_source_hash(cls, value: str) -> str:
        return require_digest(value)


class NormalizedFact(StrictModel):
    """One provenance-bound source fact, not a control evaluation or compliance claim."""

    schema_version: Literal["ccm.aws/v1"] = AWS_SCHEMA_VERSION
    fact_id: StableId
    resource_id: NonEmpty
    resource_kind: StableId
    account_id: AccountId
    region: str | None = Field(default=None, min_length=1, max_length=64)
    source: AWSObservationSource
    source_snapshot_hash: str
    attributes: dict[str, Any] = Field(json_schema_extra={"additionalProperties": True})
    content_hash: str | None = None

    @field_validator("source_snapshot_hash", "content_hash")
    @classmethod
    def _validate_hashes(cls, value: str | None) -> str | None:
        return None if value is None else require_digest(value)

    @field_validator("attributes")
    @classmethod
    def _validate_attributes(cls, value: dict[str, Any]) -> dict[str, Any]:
        _assert_safe_payload(value)
        return value

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"content_hash"}, exclude_none=True)

    def seal(self) -> NormalizedFact:
        return self.model_copy(update={"content_hash": sha256_digest(self.hash_projection())})

    def verify_integrity(self) -> bool:
        return self.content_hash is not None and self.content_hash == sha256_digest(
            self.hash_projection()
        )


class NormalizedCollection(StrictModel):
    """Offline collection output with coverage context and deterministic integrity hash."""

    schema_version: Literal["ccm.aws/v1"] = AWS_SCHEMA_VERSION
    collection_id: StableId
    account_id: AccountId
    collected_at: UTCDateTime
    source_bundle_hash: str
    readiness: CollectionReadiness
    coverage: tuple[SourceCoverage, ...]
    facts: tuple[NormalizedFact, ...]
    content_hash: str | None = None

    @field_validator("source_bundle_hash", "content_hash")
    @classmethod
    def _validate_hashes(cls, value: str | None) -> str | None:
        return None if value is None else require_digest(value)

    @model_validator(mode="after")
    def _validate_readiness(self) -> NormalizedCollection:
        all_complete = all(
            item.collection_state == CollectionState.COMPLETE for item in self.coverage
        )
        if (self.readiness == CollectionReadiness.READY) != all_complete:
            raise ValueError("readiness must exactly reflect source coverage completeness")
        return self

    def hash_projection(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"content_hash"}, exclude_none=True)

    def seal(self) -> NormalizedCollection:
        return self.model_copy(update={"content_hash": sha256_digest(self.hash_projection())})

    def verify_integrity(self) -> bool:
        return self.content_hash is not None and self.content_hash == sha256_digest(
            self.hash_projection()
        )
