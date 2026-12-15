"""Checks for VERSION and the package layer file list (scripts/package_layout.py), T2."""

import package_layout
import pytest


@pytest.mark.parametrize("text", ["0.1.0\n", "1.0.0\n", "10.20.30\n", "0.0.0\n"])
def test_a_well_formed_version_passes(text):
    assert package_layout.version_problems(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "",
        "\n",
        "0.1\n",
        "0.1.0.0\n",
        "v0.1.0\n",
        "01.1.0\n",
        "0.01.0\n",
        "0.1.0-rc1\n",
        "0.1.0",
        "0.1.0\n\n",
        " 0.1.0\n",
        "0.1.0 \n",
        "0.1.0\r\n",
    ],
)
def test_a_malformed_version_fails(text):
    assert package_layout.version_problems(text)


def test_the_full_tree_passes():
    entries = [*package_layout.LAYER, *package_layout.EXCLUDED]
    assert package_layout.entry_problems(entries) == []


def test_a_root_entry_outside_the_lists_fails_and_is_named():
    entries = [*package_layout.LAYER, *package_layout.EXCLUDED, "notes.txt"]
    problems = package_layout.entry_problems(entries)
    assert any("notes.txt" in p for p in problems)


def test_a_missing_layer_entry_fails_and_is_named():
    entries = [e for e in package_layout.LAYER if e != "expected"]
    problems = package_layout.entry_problems([*entries, *package_layout.EXCLUDED])
    assert any("expected" in p for p in problems)


def test_the_lists_match_the_spec():
    assert set(package_layout.LAYER) == {
        "certs",
        "csrs",
        "dictionary",
        "examples",
        "expected",
        "policies",
        "names.yaml",
        "README.md",
    }
    assert {"scripts", "tests", "archive", "specs", "pyproject.toml", ".github"} <= set(
        package_layout.EXCLUDED
    )
    assert not set(package_layout.LAYER) & set(package_layout.EXCLUDED)


def test_root_entries_are_the_tracked_top_level_names():
    entries = package_layout.root_entries()
    assert "VERSION" in entries
    assert "expected" in entries
    assert all("/" not in e for e in entries)


def test_check_passes_on_this_repository():
    assert package_layout.main(["check"]) == 0
