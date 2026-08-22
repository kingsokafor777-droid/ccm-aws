# Contributing

Contributions must preserve ccm-aws’ offline deterministic source-normalization boundary. A public semantic change requires compatibility review, fixture and schema regeneration, a deterministic positive and negative test, source-provenance documentation, and completion of the local quality suite.

Do not add cloud SDKs, credential discovery, network clients, live AWS calls, database clients, shell execution, random identifiers, wall-clock reads, raw customer exports, or framework/compliance conclusions. Run `ruff check .`, `ruff format --check .`, `mypy src`, `pytest`, and `make package-check` before submitting a pull request.
