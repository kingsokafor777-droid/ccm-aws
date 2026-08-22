"""Verify ccm-aws wheel contents include public code and exclude development artifacts."""

from __future__ import annotations

from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
WHEELS = sorted((ROOT / "dist").glob("ccm_aws-*.whl"))


def main() -> None:
    if len(WHEELS) != 1:
        raise SystemExit("expected exactly one ccm-aws wheel")
    with ZipFile(WHEELS[0]) as archive:
        contents = set(archive.namelist())
    required = {
        "ccm_aws/__init__.py",
        "ccm_aws/canonical.py",
        "ccm_aws/cli.py",
        "ccm_aws/models.py",
        "ccm_aws/normalizer.py",
    }
    missing = sorted(required - contents)
    prohibited_prefixes = ("tests/", "fixtures/", ".github/")
    prohibited = sorted(item for item in contents if item.startswith(prohibited_prefixes))
    if missing or prohibited:
        message = f"wheel content validation failed: missing={missing}, prohibited={prohibited}"
        raise SystemExit(message)
    print(f"VALID wheel={WHEELS[0].name} files={len(contents)}")


if __name__ == "__main__":
    main()
