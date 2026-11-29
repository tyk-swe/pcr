#!/usr/bin/env python3
# Copyright (C) 2026 tyk-swe
# SPDX-License-Identifier: AGPL-3.0-only
"""Check input documents against their schemas and their embedded twins."""
from __future__ import annotations

import argparse
from collections.abc import Hashable
import hashlib
from pathlib import Path
import re
import sys

import check_output_schema
from script_support import read_json

ROOT = Path(__file__).resolve().parent.parent

IDENTITY = re.compile(r"^packetcraftr\.([a-z0-9-]+)/v(\d+)$")

DOCUMENT_TREES = ("examples/documents", "crates/packetcraftr/data")

SCHEMA_OPTIONAL_DOCUMENTS = frozenset({
    "crates/packetcraftr/data/os-fingerprints.provenance.yaml",
    "crates/packetcraftr/data/port-catalog.provenance.yaml",
    "crates/packetcraftr/data/service-exclusions.provenance.yaml",
    "crates/packetcraftr/data/service-probes.provenance.yaml",
    "crates/packetcraftr/data/service-probes.training.v1.json",
    "crates/packetcraftr/data/udp-payloads.provenance.yaml",
})

TWIN_PAIRS = (
    ("examples/documents/service-probes.json", "crates/packetcraftr/data/service-probes.json"),
    ("examples/documents/service-exclusions.json", "crates/packetcraftr/data/service-exclusions.json"),
    ("examples/documents/os-fingerprints.json", "crates/packetcraftr/data/os-fingerprints.v1.json"),
)

HISTORICAL = (
    "schemas/historical/packetcraftr.output.v1-reset-4766fe78.schema.json",
    "2d1cc3bb26444a3a4c5dd40c818940369a53b1c6eda2eab1e618f438852581d4",
)


def schema_path(root: Path, identity: str) -> Path | None:
    match = IDENTITY.match(identity)
    if match is None:
        return None
    return root / "schemas" / f"packetcraftr.{match.group(1)}.v{match.group(2)}.schema.json"


class CheckError(Exception):
    pass


def load_jsonschema():
    try:
        import jsonschema
    except ImportError as error:
        raise CheckError('document validation requires the jsonschema package; '
                         'install python3-jsonschema or `pip install jsonschema`') from error
    return jsonschema


def read_yaml(path: Path) -> object:
    try:
        import yaml
    except ImportError as error:
        raise CheckError('YAML validation requires PyYAML. Install python3-yaml '
                         'or `pip install PyYAML`') from error

    class UniqueKeyLoader(yaml.SafeLoader):
        def compose_mapping_node(self, anchor: str | None) -> yaml.nodes.MappingNode:
            node = super().compose_mapping_node(anchor)
            # PyYAML expands merge keys later, when legitimate overrides can repeat a key.
            keys: set[object] = set()
            merge_key = object()
            for key_node, _ in node.value:
                if not isinstance(key_node, yaml.nodes.ScalarNode):
                    continue
                if key_node.tag == 'tag:yaml.org,2002:merge':
                    key = merge_key
                elif key_node.tag == 'tag:yaml.org,2002:value':
                    key = key_node.value
                else:
                    key = self.construct_object(key_node)
                if not isinstance(key, Hashable):
                    continue
                if key in keys:
                    raise yaml.constructor.ConstructorError(
                        None, None, f"duplicate key: {key_node.value}", key_node.start_mark)
                keys.add(key)
            return node

    try:
        return yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    except yaml.YAMLError as error:
        raise CheckError(f"{path}: invalid YAML: {error}") from error


def check_documents(root: Path = ROOT) -> list[str]:
    jsonschema = load_jsonschema()

    problems = []
    claimed: set[Path] = set()
    validators = {}
    checked = 0
    for tree in DOCUMENT_TREES:
        for path in sorted((root / tree).glob("*")):
            if path.suffix not in (".json", ".yaml", ".yml") or path.name.startswith("output-"):
                continue
            document = read_json(path) if path.suffix == ".json" else read_yaml(path)
            identity = document.get("schema") if isinstance(document, dict) else None
            shown = path.relative_to(root)
            if not isinstance(identity, str):
                if shown.as_posix() not in SCHEMA_OPTIONAL_DOCUMENTS:
                    problems.append(f"{shown}: expected a top-level 'schema' string")
                continue
            if check_output_schema.is_output_identity(identity):
                continue
            schema = schema_path(root, identity)
            if schema is None:
                problems.append(f"{shown}: unrecognised schema identity {identity!r}")
                continue
            if not schema.is_file():
                problems.append(f"{shown}: schema {identity} has no file at {schema.relative_to(root)}")
                continue
            claimed.add(schema)
            if schema not in validators:
                parsed = read_json(schema)
                shown_schema = schema.relative_to(root)
                if not isinstance(parsed, (dict, bool)):
                    raise CheckError(f"{shown_schema}: invalid schema: expected an object or boolean")
                validator_class = jsonschema.validators.validator_for(parsed)
                try:
                    validator_class.check_schema(parsed)
                except jsonschema.SchemaError as error:
                    raise CheckError(f"{shown_schema}: invalid schema: {error.message}") from error
                validators[schema] = validator_class(parsed)
            validator = validators[schema]
            for error in sorted(validator.iter_errors(document), key=lambda error: list(error.path)):
                where = ".".join(str(part) for part in error.path) or "<root>"
                problems.append(f"{shown}: {where}: {error.message}")
            checked += 1
    if checked == 0:
        problems.append("no input documents were checked against a schema")
    for schema in sorted((root / "schemas").glob("*.schema.json")):
        if ".output." not in schema.name and schema not in claimed:
            problems.append(f"{schema.relative_to(root)}: no document claims this schema")
    for first, second in TWIN_PAIRS:
        if (root / first).read_bytes() != (root / second).read_bytes():
            problems.append(f"{first} and {second} must stay byte-identical")

    security = (root / check_output_schema.CONTRACT).read_text()
    try:
        emitted = check_output_schema.read_identity(security)
    except check_output_schema.CheckError as error:
        problems.append(str(error))
    else:
        forwarding = (root / "examples/consumers/forwarding.py").read_text()
        consumer = re.search(r'^SCHEMA = "([^"]+)"', forwarding, re.M)
        if consumer is None or consumer.group(1) != emitted.identifier:
            problems.append("examples/consumers/forwarding.py SCHEMA disagrees with OUTPUT_SCHEMA")

    historical, digest = HISTORICAL
    actual = hashlib.sha256((root / historical).read_bytes()).hexdigest()
    if actual != digest:
        problems.append(f"{historical}: frozen schema changed (sha256 {actual})")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    try:
        problems = check_documents(args.root.resolve())
    except (CheckError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print(f"{len(problems)} document problem(s)", file=sys.stderr)
        return 1
    print("all input documents validate against their schemas")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
