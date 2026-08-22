# ccm-aws

`ccm-aws` turns caller-supplied, read-only AWS API snapshots into deterministic normalized facts and explicit collection coverage. It covers identity, storage, CloudTrail, Config, KMS, VPC/network, encryption, and logging source surfaces without cloud SDK, credential, database, network, clock, or mutation dependency in its release package and tests.

> **Scope boundary:** ccm-aws normalizes supplied source facts. It does not authenticate to AWS, prove collection completeness outside the submitted bundle, evaluate controls, certify compliance, issue remediation, or provide an audit opinion.

## Contract surface

| Contract | Responsibility |
|---|---|
| `SourceSnapshot` | Self-sealing API snapshot with account/scope, source version, explicit completeness state, pagination metadata, and sanitized payload. |
| `CollectionBundle` | Exact expected-source coverage for one account/collection unit; every snapshot must be sealed before the bundle can be sealed. |
| `NormalizedFact` | Provenance-bound source fact with resource identity, kind, region, attributes, snapshot hash, and content hash. |
| `NormalizedCollection` | Coverage-aware output whose `ready` state is allowed only when every submitted expected source is complete. |

Missing, partial, unavailable, and error source states stay visible. They never become a silent secure default or a control pass.

## Local workflow

```bash
python -m pip install -r requirements-dev.txt
python -m pip install -e .
python scripts/build_fixtures.py
python scripts/export_schemas.py
ruff check .
ruff format --check .
mypy src
pytest
ccm-aws validate-bundle fixtures/account-snapshot.bundle.json
ccm-aws normalize fixtures/account-snapshot.bundle.json
```

## AWS source boundary

The design uses documented read-only source responses. IAM `ListUsers` is paginated and omits some user attributes; S3 recommends paginated `ListBuckets`; CloudTrail exposes trail configuration such as multi-region, global-event, log-validation, and KMS settings; and AWS Config recorder definition and status remain distinct coverage surfaces. [1] [2] [3] [4]

See [docs/design.md](docs/design.md) for API-source, scope, integrity, and non-goal details.

## Security

Report vulnerabilities privately through GitHub Security Advisories. Do not submit AWS credentials, account exports, resource policies, CloudTrail events, customer configuration, or exploit details in public issues.

## License

Apache-2.0. See [LICENSE](LICENSE).

## References

[1] [AWS IAM API Reference, *ListUsers*](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListUsers.html)

[2] [Amazon S3 API Reference, *ListBuckets*](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBuckets.html)

[3] [AWS CloudTrail API Reference, *DescribeTrails*](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DescribeTrails.html)

[4] [AWS Config API Reference, *DescribeConfigurationRecorders*](https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorders.html)
