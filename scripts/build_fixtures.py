"""Build sealed synthetic AWS snapshot and normalization fixtures without AWS access."""

from __future__ import annotations

import json
from pathlib import Path

from ccm_aws.models import (
    AWSObservationSource,
    CollectionBundle,
    CollectionState,
    SnapshotScope,
    SourceSnapshot,
)
from ccm_aws.normalizer import normalize_bundle

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
ACCOUNT_ID = "123456789012"
OBSERVED_AT = "2026-08-21T17:42:00Z"
TRAIL_ARN = "arn:aws:cloudtrail:us-east-1:123456789012:trail/organization-trail"
RECORDER_ARN = "arn:aws:config:us-east-1:123456789012:configuration-recorder/default"


def snapshot(
    source: AWSObservationSource,
    scope: SnapshotScope,
    payload: dict[str, object],
    *,
    region: str | None = None,
) -> SourceSnapshot:
    return SourceSnapshot(
        source=source,
        account_id=ACCOUNT_ID,
        scope=scope,
        region=region,
        observed_at=OBSERVED_AT,
        api_version="2026-08-21",
        collection_state=CollectionState.COMPLETE,
        page_count=1,
        payload=payload,
    ).seal()


def dump(name: str, payload: object) -> None:
    (FIXTURES / name).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    FIXTURES.mkdir(exist_ok=True)
    region = "us-east-1"
    snapshots = (
        snapshot(
            AWSObservationSource.IAM_USERS,
            SnapshotScope.GLOBAL,
            {
                "Users": [
                    {
                        "Arn": "arn:aws:iam::123456789012:user/alice",
                        "Path": "/",
                        "UserId": "AIDAEXAMPLEALICE",
                        "UserName": "alice",
                        "PasswordLastUsed": "2026-08-01T00:00:00Z",
                    }
                ]
            },
        ),
        snapshot(
            AWSObservationSource.IAM_MFA_DEVICES,
            SnapshotScope.GLOBAL,
            {
                "MFADevices": [
                    {
                        "EnableDate": "2026-01-01T00:00:00Z",
                        "SerialNumber": "arn:aws:iam::123456789012:mfa/alice",
                        "UserName": "alice",
                    }
                ]
            },
        ),
        snapshot(
            AWSObservationSource.S3_BUCKETS,
            SnapshotScope.GLOBAL,
            {
                "Buckets": [
                    {
                        "BucketArn": "arn:aws:s3:::example-evidence-store",
                        "BucketRegion": region,
                        "Name": "example-evidence-store",
                    }
                ]
            },
        ),
        snapshot(
            AWSObservationSource.S3_DEFAULT_ENCRYPTION,
            SnapshotScope.REGIONAL,
            {
                "Buckets": [
                    {
                        "Name": "example-evidence-store",
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": "arn:aws:kms:us-east-1:123456789012:key/example",
                    }
                ]
            },
            region=region,
        ),
        snapshot(
            AWSObservationSource.S3_PUBLIC_ACCESS_BLOCK,
            SnapshotScope.REGIONAL,
            {
                "Buckets": [
                    {
                        "BlockPublicAcls": True,
                        "BlockPublicPolicy": True,
                        "IgnorePublicAcls": True,
                        "Name": "example-evidence-store",
                        "RestrictPublicBuckets": True,
                    }
                ]
            },
            region=region,
        ),
        snapshot(
            AWSObservationSource.CLOUDTRAIL_TRAILS,
            SnapshotScope.REGIONAL,
            {
                "trailList": [
                    {
                        "IncludeGlobalServiceEvents": True,
                        "IsMultiRegionTrail": True,
                        "KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/example",
                        "LogFileValidationEnabled": True,
                        "Name": "organization-trail",
                        "S3BucketName": "example-evidence-store",
                        "TrailARN": TRAIL_ARN,
                    }
                ]
            },
            region=region,
        ),
        snapshot(
            AWSObservationSource.CONFIG_RECORDERS,
            SnapshotScope.REGIONAL,
            {
                "ConfigurationRecorders": [
                    {
                        "arn": RECORDER_ARN,
                        "name": "default",
                        "recordingGroup": {
                            "allSupported": True,
                            "includeGlobalResourceTypes": True,
                        },
                    }
                ]
            },
            region=region,
        ),
        snapshot(
            AWSObservationSource.KMS_KEY_METADATA,
            SnapshotScope.REGIONAL,
            {
                "Keys": [
                    {
                        "Arn": "arn:aws:kms:us-east-1:123456789012:key/example",
                        "KeyManager": "CUSTOMER",
                        "KeyState": "Enabled",
                        "KeyUsage": "ENCRYPT_DECRYPT",
                    }
                ]
            },
            region=region,
        ),
        snapshot(
            AWSObservationSource.SECURITY_GROUPS,
            SnapshotScope.REGIONAL,
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-0123456789abcdef0",
                        "GroupName": "application",
                        "IpPermissions": [],
                        "IpPermissionsEgress": [],
                        "VpcId": "vpc-0123456789abcdef0",
                    }
                ]
            },
            region=region,
        ),
        snapshot(
            AWSObservationSource.FLOW_LOGS,
            SnapshotScope.REGIONAL,
            {
                "FlowLogs": [
                    {
                        "FlowLogId": "fl-0123456789abcdef0",
                        "FlowLogStatus": "ACTIVE",
                        "ResourceId": "vpc-0123456789abcdef0",
                        "TrafficType": "ALL",
                    }
                ]
            },
            region=region,
        ),
    )
    bundle = CollectionBundle(
        collection_id="aws_baseline",
        account_id=ACCOUNT_ID,
        collector_version="1.0.0",
        collected_at=OBSERVED_AT,
        expected_sources=tuple(item.source for item in snapshots),
        snapshots=snapshots,
    ).seal()
    collection = normalize_bundle(bundle)
    dump("account-snapshot.bundle.json", bundle.model_dump(mode="json"))
    dump("account-normalized.collection.json", collection.model_dump(mode="json"))


if __name__ == "__main__":
    main()
