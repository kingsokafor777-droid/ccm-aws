from __future__ import annotations

from ccm_aws import (
    AWSObservationSource,
    CollectionBundle,
    CollectionState,
    SnapshotScope,
    SourceSnapshot,
)

ACCOUNT_ID = "123456789012"
OBSERVED_AT = "2026-08-21T17:42:00Z"


def snapshot(
    source: AWSObservationSource = AWSObservationSource.IAM_USERS,
    *,
    scope: SnapshotScope = SnapshotScope.GLOBAL,
    region: str | None = None,
    state: CollectionState = CollectionState.COMPLETE,
    page_count: int = 1,
    reason: str | None = None,
    payload: dict[str, object] | None = None,
) -> SourceSnapshot:
    records = {"Users": [{"Arn": "arn:aws:iam::123456789012:user/alice", "UserName": "alice"}]}
    return SourceSnapshot(
        source=source,
        account_id=ACCOUNT_ID,
        scope=scope,
        region=region,
        observed_at=OBSERVED_AT,
        api_version="2026-08-21",
        collection_state=state,
        page_count=page_count,
        status_reason=reason,
        payload=payload if payload is not None else records,
    )


def sealed_snapshot(
    source: AWSObservationSource = AWSObservationSource.IAM_USERS,
    **kwargs: object,
) -> SourceSnapshot:
    return snapshot(source, **kwargs).seal()


def bundle(*snapshots: SourceSnapshot) -> CollectionBundle:
    return CollectionBundle(
        collection_id="aws_baseline",
        account_id=ACCOUNT_ID,
        collector_version="1.0.0",
        collected_at=OBSERVED_AT,
        expected_sources=tuple(item.source for item in snapshots),
        snapshots=snapshots,
    )
