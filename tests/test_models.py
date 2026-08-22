from __future__ import annotations

import pytest
from pydantic import ValidationError

from ccm_aws import (
    AWSObservationSource,
    CollectionBundle,
    CollectionReadiness,
    CollectionState,
    NormalizedCollection,
    SnapshotScope,
    SourceCoverage,
)

from .helpers import ACCOUNT_ID, OBSERVED_AT, bundle, sealed_snapshot, snapshot


def test_snapshot_scope_status_payload_and_integrity_rules() -> None:
    with pytest.raises(ValidationError):
        snapshot(region="us-east-1")
    with pytest.raises(ValidationError):
        snapshot(
            state=CollectionState.COMPLETE,
            reason="unexpected",
        )
    with pytest.raises(ValidationError):
        snapshot(
            state=CollectionState.PARTIAL,
            page_count=0,
            reason="pagination interrupted",
        )
    with pytest.raises(ValidationError):
        snapshot(payload={"Users": [], "AccessKeyId": "forbidden"})
    with pytest.raises(ValidationError):
        snapshot(payload={"Users": [], "score": 1.5})
    unavailable = snapshot(
        state=CollectionState.UNAVAILABLE,
        page_count=0,
        reason="permission not granted",
    ).seal()
    assert unavailable.verify_integrity()
    changed = unavailable.model_copy(update={"api_version": "changed"})
    assert not changed.verify_integrity()


def test_bundle_requires_exact_account_source_coverage_and_sealed_snapshots() -> None:
    unsealed = snapshot()
    with pytest.raises(ValueError):
        bundle(unsealed).seal()
    first = sealed_snapshot()
    with pytest.raises(ValidationError):
        CollectionBundle(
            collection_id="duplicate_sources",
            account_id=ACCOUNT_ID,
            collector_version="1.0.0",
            collected_at=OBSERVED_AT,
            expected_sources=(AWSObservationSource.IAM_USERS,),
            snapshots=(first, first),
        )
    wrong_account = sealed_snapshot().model_copy(update={"account_id": "210987654321"})
    with pytest.raises(ValidationError):
        bundle(wrong_account)
    sealed = bundle(first).seal()
    assert sealed.verify_integrity()
    assert not sealed.model_copy(update={"collection_id": "changed_id"}).verify_integrity()


def test_normalized_collection_readiness_exactly_matches_coverage() -> None:
    coverage = SourceCoverage(
        source=AWSObservationSource.IAM_USERS,
        scope=SnapshotScope.GLOBAL,
        collection_state=CollectionState.COMPLETE,
        source_hash="sha256:" + ("0" * 64),
    )
    with pytest.raises(ValidationError):
        NormalizedCollection(
            collection_id="aws_baseline",
            account_id=ACCOUNT_ID,
            collected_at=OBSERVED_AT,
            source_bundle_hash="sha256:" + ("1" * 64),
            readiness=CollectionReadiness.DEGRADED,
            coverage=(coverage,),
            facts=(),
        )
