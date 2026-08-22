"""Pure normalization of sealed AWS API snapshots into provenance-bound collection facts."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from .canonical import stable_identifier
from .models import (
    AWSObservationSource,
    CollectionBundle,
    CollectionReadiness,
    CollectionState,
    NormalizedCollection,
    NormalizedFact,
    SourceCoverage,
    SourceSnapshot,
)

RECORD_KEYS: Final[dict[AWSObservationSource, str]] = {
    AWSObservationSource.IAM_USERS: "Users",
    AWSObservationSource.IAM_MFA_DEVICES: "MFADevices",
    AWSObservationSource.S3_BUCKETS: "Buckets",
    AWSObservationSource.S3_DEFAULT_ENCRYPTION: "Buckets",
    AWSObservationSource.S3_PUBLIC_ACCESS_BLOCK: "Buckets",
    AWSObservationSource.S3_VERSIONING: "Buckets",
    AWSObservationSource.CLOUDTRAIL_TRAILS: "trailList",
    AWSObservationSource.CLOUDTRAIL_STATUS: "trailList",
    AWSObservationSource.CONFIG_RECORDERS: "ConfigurationRecorders",
    AWSObservationSource.CONFIG_RECORDER_STATUS: "ConfigurationRecorders",
    AWSObservationSource.KMS_KEYS: "Keys",
    AWSObservationSource.KMS_KEY_METADATA: "Keys",
    AWSObservationSource.KMS_KEY_ROTATION: "Keys",
    AWSObservationSource.VPCS: "Vpcs",
    AWSObservationSource.SECURITY_GROUPS: "SecurityGroups",
    AWSObservationSource.NETWORK_ACLS: "NetworkAcls",
    AWSObservationSource.FLOW_LOGS: "FlowLogs",
    AWSObservationSource.VPC_ENDPOINTS: "VpcEndpoints",
}

RESOURCE_KINDS: Final[dict[AWSObservationSource, str]] = {
    AWSObservationSource.IAM_USERS: "aws_iam_user",
    AWSObservationSource.IAM_MFA_DEVICES: "aws_iam_user_mfa",
    AWSObservationSource.S3_BUCKETS: "aws_s3_bucket",
    AWSObservationSource.S3_DEFAULT_ENCRYPTION: "aws_s3_bucket_encryption",
    AWSObservationSource.S3_PUBLIC_ACCESS_BLOCK: "aws_s3_bucket_public_access",
    AWSObservationSource.S3_VERSIONING: "aws_s3_bucket_versioning",
    AWSObservationSource.CLOUDTRAIL_TRAILS: "aws_cloudtrail_trail",
    AWSObservationSource.CLOUDTRAIL_STATUS: "aws_cloudtrail_trail_status",
    AWSObservationSource.CONFIG_RECORDERS: "aws_config_recorder",
    AWSObservationSource.CONFIG_RECORDER_STATUS: "aws_config_recorder_status",
    AWSObservationSource.KMS_KEYS: "aws_kms_key",
    AWSObservationSource.KMS_KEY_METADATA: "aws_kms_key_metadata",
    AWSObservationSource.KMS_KEY_ROTATION: "aws_kms_key_rotation",
    AWSObservationSource.VPCS: "aws_vpc",
    AWSObservationSource.SECURITY_GROUPS: "aws_security_group",
    AWSObservationSource.NETWORK_ACLS: "aws_network_acl",
    AWSObservationSource.FLOW_LOGS: "aws_flow_log",
    AWSObservationSource.VPC_ENDPOINTS: "aws_vpc_endpoint",
}

IDENTIFIER_KEYS: Final[dict[AWSObservationSource, tuple[str, ...]]] = {
    AWSObservationSource.IAM_USERS: ("Arn", "UserId", "UserName"),
    AWSObservationSource.IAM_MFA_DEVICES: ("UserArn", "UserId", "UserName"),
    AWSObservationSource.S3_BUCKETS: ("BucketArn", "Name"),
    AWSObservationSource.S3_DEFAULT_ENCRYPTION: ("BucketArn", "Name"),
    AWSObservationSource.S3_PUBLIC_ACCESS_BLOCK: ("BucketArn", "Name"),
    AWSObservationSource.S3_VERSIONING: ("BucketArn", "Name"),
    AWSObservationSource.CLOUDTRAIL_TRAILS: ("TrailARN", "Name"),
    AWSObservationSource.CLOUDTRAIL_STATUS: ("TrailARN", "Name"),
    AWSObservationSource.CONFIG_RECORDERS: ("arn", "name"),
    AWSObservationSource.CONFIG_RECORDER_STATUS: ("arn", "name"),
    AWSObservationSource.KMS_KEYS: ("KeyArn", "KeyId"),
    AWSObservationSource.KMS_KEY_METADATA: ("Arn", "KeyArn", "KeyId"),
    AWSObservationSource.KMS_KEY_ROTATION: ("KeyArn", "KeyId"),
    AWSObservationSource.VPCS: ("VpcId",),
    AWSObservationSource.SECURITY_GROUPS: ("GroupId",),
    AWSObservationSource.NETWORK_ACLS: ("NetworkAclId",),
    AWSObservationSource.FLOW_LOGS: ("FlowLogId",),
    AWSObservationSource.VPC_ENDPOINTS: ("VpcEndpointId",),
}


class NormalizationError(ValueError):
    """Raised when an AWS source snapshot cannot be normalized safely and deterministically."""


def _records(snapshot: SourceSnapshot) -> tuple[Mapping[str, Any], ...]:
    key = RECORD_KEYS[snapshot.source]
    raw = snapshot.payload.get(key, [])
    if not isinstance(raw, list):
        raise NormalizationError(f"{snapshot.source.value} payload field '{key}' must be an array")
    if any(not isinstance(item, Mapping) for item in raw):
        raise NormalizationError(f"{snapshot.source.value} payload records must be objects")
    return tuple(raw)


def _resource_id(snapshot: SourceSnapshot, record: Mapping[str, Any]) -> str:
    for key in IDENTIFIER_KEYS[snapshot.source]:
        value = record.get(key)
        if isinstance(value, str) and value:
            if (
                snapshot.source
                in {
                    AWSObservationSource.S3_BUCKETS,
                    AWSObservationSource.S3_DEFAULT_ENCRYPTION,
                    AWSObservationSource.S3_PUBLIC_ACCESS_BLOCK,
                    AWSObservationSource.S3_VERSIONING,
                }
                and key == "Name"
            ):
                return f"arn:aws:s3:::{value}"
            return value
    identifiers = IDENTIFIER_KEYS[snapshot.source]
    message = f"{snapshot.source.value} record lacks one of {identifiers} identifiers"
    raise NormalizationError(message)


def _normalize_snapshot(snapshot: SourceSnapshot) -> tuple[NormalizedFact, ...]:
    if not snapshot.verify_integrity():
        raise NormalizationError(f"{snapshot.source.value} snapshot hash does not verify")
    if snapshot.content_hash is None:  # Defensive guard for static typing after verify_integrity.
        raise NormalizationError(f"{snapshot.source.value} snapshot is unsealed")
    facts: list[NormalizedFact] = []
    for position, record in enumerate(_records(snapshot)):
        resource_id = _resource_id(snapshot, record)
        fact_id = stable_identifier(
            "awsfact",
            {
                "source": snapshot.source.value,
                "snapshot_hash": snapshot.content_hash,
                "resource_id": resource_id,
                "position": position,
            },
        )
        facts.append(
            NormalizedFact(
                fact_id=fact_id,
                resource_id=resource_id,
                resource_kind=RESOURCE_KINDS[snapshot.source],
                account_id=snapshot.account_id,
                region=snapshot.region,
                source=snapshot.source,
                source_snapshot_hash=snapshot.content_hash,
                attributes=dict(record),
            ).seal()
        )
    return tuple(facts)


def normalize_bundle(bundle: CollectionBundle) -> NormalizedCollection:
    """Normalize a verified bundle without network, mutation, or clock access."""
    if not bundle.verify_integrity():
        raise NormalizationError("collection bundle hash does not verify")
    if bundle.content_hash is None:  # Defensive guard for static typing after verify_integrity.
        raise NormalizationError("collection bundle is unsealed")
    coverage = tuple(
        SourceCoverage(
            source=snapshot.source,
            scope=snapshot.scope,
            region=snapshot.region,
            collection_state=snapshot.collection_state,
            source_hash=snapshot.content_hash or "",
            status_reason=snapshot.status_reason,
        )
        for snapshot in bundle.snapshots
    )
    readiness = (
        CollectionReadiness.READY
        if all(item.collection_state == CollectionState.COMPLETE for item in coverage)
        else CollectionReadiness.DEGRADED
    )
    facts = tuple(fact for snapshot in bundle.snapshots for fact in _normalize_snapshot(snapshot))
    return NormalizedCollection(
        collection_id=bundle.collection_id,
        account_id=bundle.account_id,
        collected_at=bundle.collected_at,
        source_bundle_hash=bundle.content_hash,
        readiness=readiness,
        coverage=coverage,
        facts=facts,
    ).seal()
