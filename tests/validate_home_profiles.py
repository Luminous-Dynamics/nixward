#!/usr/bin/env python3
"""Validate Nixward home-network and hardware role JSON fixtures (Draft 2020-12)."""
from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs" / "schemas"
FIXTURES = ROOT / "docs" / "fixtures"
FORMAT = FormatChecker()


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    network_schema = read(SCHEMAS / "home-network-profile-v0.1.schema.json")
    fact_schema = read(SCHEMAS / "hardware-fact-v0.1.schema.json")
    fixture_schema = read(SCHEMAS / "hardware-facts-fixture-v0.1.schema.json")

    for schema in (network_schema, fact_schema, fixture_schema):
        Draft202012Validator.check_schema(schema)

    Draft202012Validator(network_schema, format_checker=FORMAT).validate(
        read(FIXTURES / "home-network-profile-v0.1.json")
    )

    expected_roles = {"laptop", "workstation", "home_server", "gateway"}
    seen_roles = set()
    count = 0
    for path in sorted(FIXTURES.glob("hardware-facts-*.v0.1.synthetic.json")):
        fixture = read(path)
        Draft202012Validator(fixture_schema, format_checker=FORMAT).validate(fixture)
        seen_roles.add(fixture["asset_role"])
        fact_paths = set()
        for fact in fixture["facts"]:
            Draft202012Validator(fact_schema, format_checker=FORMAT).validate(fact)
            if fact["path"] in fact_paths:
                raise ValueError(f"{path.name}: duplicate fact path {fact['path']}")
            fact_paths.add(fact["path"])
            if fact["status"] in {"unknown", "unavailable", "permission_denied", "invalid"} and "value" in fact:
                raise ValueError(f"{path.name}: {fact['status']} fact fabricated a value")
            if fact["status"] in {"observed", "derived", "stale"} and "evidence_digest" not in fact:
                raise ValueError(f"{path.name}: known fact lacks an evidence digest")
            count += 1

    if seen_roles != expected_roles:
        raise ValueError(f"expected roles {sorted(expected_roles)}, found {sorted(seen_roles)}")
    print(f"PASS: 1 network fixture, {len(seen_roles)} hardware roles, {count} hardware facts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
