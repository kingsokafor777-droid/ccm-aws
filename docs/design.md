# ccm-aws collection and normalization contract

## Purpose and boundary

`ccm-aws` is the read-only AWS source adapter for the CCM program. It converts caller-supplied AWS API snapshots into deterministic, normalized collection records and evidence-ready resource views for later `ccm-controls` and `ccm-assessor` use. The v1 package never discovers credentials, invokes `boto3`, opens a network connection, writes to AWS, mutates a resource, manages a database, or evaluates a compliance framework.

Live collection is intentionally outside the release package. A later opt-in runner may fetch the documented read-only APIs under a dedicated least-privilege role, paginate every response, serialize raw snapshots through a protected evidence store, and submit snapshots to this offline normalizer. Tests use only static synthetic fixtures.

## Source surface and normalization

| Domain | Intended read-only source surface | v1 normalized posture fields | Completeness boundary |
|---|---|---|---|
| Identity | IAM `ListUsers`, then bounded per-user metadata supplied by the caller | user ARN, path, creation time, password-use metadata, MFA state | `ListUsers` omits some user attributes, so a snapshot must label any absent enrichment explicitly. |
| Storage and encryption | S3 bucket inventory plus supplied encryption/public-access/versioning snapshots | bucket ARN/name/region, default encryption state, public-access posture, versioning | Bucket inventory and each enrichment source are separately tracked; no absence is inferred as secure. |
| Logging | CloudTrail `DescribeTrails`, plus supplied status and event-selector snapshots | trail ARN, home region, multi-region/org/global-event flags, log validation, destination, KMS reference | Shadow/organization-trail behavior is explicit; a regional snapshot cannot imply account-wide coverage. |
| Configuration | AWS Config `DescribeConfigurationRecorders` plus supplied recorder status | recorder name/ARN, recording scope, global-resource inclusion, recording mode | Recorder definition and recorder status are distinct sources; missing status is a coverage gap. |
| Keys | KMS key inventory plus supplied descriptions/rotation state | key ID/ARN, key state, manager, rotation status, usage | Listing and enrichment are separately represented; no key-policy interpretation is performed. |
| Network | VPC, security-group, network ACL, flow-log, and endpoint snapshots | VPC/resource identifiers, ingress/egress summaries, flow-log state, endpoint metadata | Regional scope is mandatory; the adapter does not infer uncollected Regions. |

## Collection invariants

Each submitted source snapshot declares account ID, collection region or global scope, source operation, source API version, collector version, deterministic collection time supplied by the caller, pagination/completeness state, and a canonical payload hash. The normalizer rejects incomplete pages presented as complete, unknown snapshot types, wrong account scope, raw credentials, floats, or noncanonical payloads.

Normalized assets preserve source provenance and source-completeness state. They do not include access keys, session tokens, private key material, raw CloudTrail events, full resource policies, or arbitrary configuration dumps. Later evidence storage owns encrypted raw payload retention; later controls own pass/fail interpretation.

> A normalized field marked `unknown` or a missing required source is a coverage condition, not a secure default and not an automatic control result.

## AWS API observations

IAM `ListUsers` is pageable and may return fewer entries than the requested maximum; callers must check `IsTruncated` and continue with `Marker`. It also returns only a subset of user attributes. Amazon S3 recommends paginated `ListBuckets` requests, especially for accounts with elevated bucket quotas. CloudTrail `DescribeTrails` includes configuration such as multi-Region status, global-service events, log-file validation, KMS key reference, and organization-trail state. AWS Config’s recorder description and recorder-status surfaces are separate and its request permits only one named recorder. [1] [2] [3] [4]

## Non-negotiable rules

1. No live cloud call, credential discovery, or cloud SDK import belongs in v1 source or tests.
2. Every source has explicit `complete`, `partial`, `unavailable`, or `error` collection state; `partial` and `unavailable` never become a silent success.
3. Snapshot transport is deterministic and caller-supplied. The package does not trust timestamps from a local clock or generate random identifiers.
4. The adapter normalizes source facts only. It does not embed framework text, infer compliance, or issue remediation.
5. Raw snapshots may contain sensitive configuration; public fixtures must be synthetic and sanitized.

## References

[1] [AWS IAM API Reference, *ListUsers*](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListUsers.html)

[2] [Amazon S3 API Reference, *ListBuckets*](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBuckets.html)

[3] [AWS CloudTrail API Reference, *DescribeTrails*](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DescribeTrails.html)

[4] [AWS Config API Reference, *DescribeConfigurationRecorders*](https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorders.html)
