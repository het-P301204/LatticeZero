"""The assessment export validates against packages/shared/schemas/latticezero-assessment.v1.schema.json.

``jsonschema`` is not a project dependency, so this file carries a small validator for exactly the
keywords the schema uses (type, const, enum, required, properties, additionalProperties,
propertyNames, items, minItems, maxItems, minimum, maximum, pattern, oneOf, $ref, format date-time).
"""

import json
import re
from datetime import datetime

import pytest

from latticezero.config import REPO_ROOT
from latticezero.models import Scan
from latticezero.scanner.demo import seed_demo
from latticezero.scanner.export import SCHEMA_ID, SCHEMA_VERSION, assessment_export

SCHEMA = json.loads((REPO_ROOT / "packages/shared/schemas/latticezero-assessment.v1.schema.json").read_text())
_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
_KNOWN = {
    "$schema",
    "$id",
    "title",
    "description",
    "$defs",
    "type",
    "const",
    "enum",
    "required",
    "properties",
    "additionalProperties",
    "propertyNames",
    "items",
    "minItems",
    "maxItems",
    "minimum",
    "maximum",
    "pattern",
    "oneOf",
    "$ref",
    "format",
}


def _is_type(v, t):
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, int | float) and not isinstance(v, bool)
    return isinstance(v, _TYPES[t])


def validate(v, s, path="$"):
    errors: list[str] = []
    assert set(s) <= _KNOWN, f"validator does not support {set(s) - _KNOWN}"
    if "$ref" in s:
        node = SCHEMA
        for part in s["$ref"].lstrip("#/").split("/"):
            node = node[part]
        return validate(v, node, path)
    if "type" in s:
        types = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(_is_type(v, t) for t in types):
            return [f"{path}: {v!r} is not {types}"]
    if "const" in s and v != s["const"]:
        errors.append(f"{path}: {v!r} != {s['const']!r}")
    if "enum" in s and v not in s["enum"]:
        errors.append(f"{path}: {v!r} not in enum")
    if "oneOf" in s:
        ok = [o for o in s["oneOf"] if not validate(v, o, path)]
        if len(ok) != 1:
            errors.append(f"{path}: matches {len(ok)} oneOf branches")
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                errors.append(f"{path}: missing {k}")
        props = s.get("properties", {})
        for k, val in v.items():
            if "propertyNames" in s:
                errors += validate(k, s["propertyNames"], f"{path}.<{k}>")
            if k in props:
                errors += validate(val, props[k], f"{path}.{k}")
            elif s.get("additionalProperties") is False:
                errors.append(f"{path}: unexpected {k}")
            elif isinstance(s.get("additionalProperties"), dict):
                errors += validate(val, s["additionalProperties"], f"{path}.{k}")
    if isinstance(v, list):
        if len(v) < s.get("minItems", 0) or len(v) > s.get("maxItems", 1 << 30):
            errors.append(f"{path}: bad length")
        if "items" in s:
            for i, item in enumerate(v):
                errors += validate(item, s["items"], f"{path}[{i}]")
    is_num = isinstance(v, int | float) and not isinstance(v, bool)
    if is_num and (v < s.get("minimum", float("-inf")) or v > s.get("maximum", float("inf"))):
        errors.append(f"{path}: {v} out of range")
    if isinstance(v, str):
        if "pattern" in s and not re.search(s["pattern"], v):
            errors.append(f"{path}: {v!r} !~ {s['pattern']}")
        if s.get("format") == "date-time":
            try:
                datetime.fromisoformat(v)
            except ValueError:
                errors.append(f"{path}: not ISO-8601")
    return errors


def test_schema_identity():
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["$id"] == SCHEMA_ID
    assert SCHEMA["properties"]["schema_version"]["const"] == SCHEMA_VERSION


def test_validator_catches_errors():
    assert validate({"schema_version": "x"}, SCHEMA)  # sanity: the validator is not a no-op


@pytest.fixture
def demo_scans(client, db):  # client: runs the app lifespan (DB migrations)
    seed_demo(db)
    yield list(db.query(Scan).filter(Scan.is_demo.is_(True)))
    from latticezero.scanner.demo import delete_demo

    delete_demo(db)


def test_demo_exports_validate(db, demo_scans):
    assert len(demo_scans) == 4
    for scan in demo_scans:
        doc = json.loads(json.dumps(assessment_export(db, scan)))
        assert validate(doc, SCHEMA) == [], scan.host
        assert doc["is_demo"] is True


def test_live_scan_export_validates(client, db, monkeypatch):
    from . import test_scan_api as t

    monkeypatch.setattr(t.tls, "probe", t.FakeProbe())
    monkeypatch.setattr(t.tls, "available", lambda: True)
    monkeypatch.setattr(t.ssrf, "resolve_host", lambda h, p: [t.PUBLIC_IP])
    sid = t._submit(client, "schema.example.com")
    t._wait(client, sid)
    doc = client.get(f"/api/v1/scans/{sid}/export").json()
    assert validate(doc, SCHEMA) == []
