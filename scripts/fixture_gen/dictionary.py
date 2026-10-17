"""Names to dotted OIDs, read from names.yaml and the test composites."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
TEST_ARC = "1.3.6.1.4.1.999979"
UNKNOWN_OID = f"{TEST_ARC}.9.9"
BINDING_REFERENCE_OID = f"{TEST_ARC}.1.1"  # placeholder: the project PEN is not registered


def _entries(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _load():
    names = _entries(ROOT / "names.yaml")
    for entry in _entries(ROOT / "dictionary" / "composites.yaml"):
        names[entry["name"]] = entry["oid"]
    return names


NAMES = _load()


def oid_of(name):
    """A dictionary name, or a dotted OID returned as is."""
    return NAMES.get(name, name)
