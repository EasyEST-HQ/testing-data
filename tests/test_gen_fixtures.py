"""Checks for the generator command: sync and check (scripts/gen_fixtures.py)."""

import shutil
from pathlib import Path

import gen_fixtures
import pytest
from fixture_gen import sync

ROOT = Path(__file__).resolve().parents[1]
GENERATED = ("csrs", "certs", "expected")


@pytest.fixture(scope="module")
def built():
    return sync.build()


@pytest.fixture
def copy(tmp_path):
    for folder in GENERATED:
        shutil.copytree(ROOT / folder, tmp_path / folder)
    return tmp_path


def test_check_passes_on_a_clean_tree():
    assert gen_fixtures.main(["check"]) == 0


def test_two_builds_are_byte_identical(built):
    assert sync.build() == built


def test_sync_writes_exactly_the_committed_files(built, tmp_path):
    sync.write(tmp_path, built)
    written = {
        p.relative_to(tmp_path).as_posix(): p.read_bytes()
        for p in tmp_path.rglob("*")
        if p.is_file()
    }
    assert written == built
    for path, data in built.items():
        assert (ROOT / path).read_bytes() == data, path


def test_a_changed_byte_is_reported_and_named(built, copy):
    target = next(p for p in sorted((copy / "csrs").glob("*.pem")))
    target.write_bytes(target.read_bytes().replace(b"A", b"B", 1))
    assert any(f"csrs/{target.name}" in problem for problem in sync.diff(copy, built))


def test_a_stray_file_is_reported_and_named(built, copy):
    (copy / "certs" / "stray.pem").write_text("x", encoding="utf-8")
    assert any("certs/stray.pem" in problem for problem in sync.diff(copy, built))


@pytest.mark.parametrize("folder", GENERATED)
def test_a_missing_readme_is_reported(built, copy, folder):
    (copy / folder / "README.md").unlink()
    assert any(f"{folder}/README.md" in problem for problem in sync.diff(copy, built))


@pytest.mark.parametrize("folder", GENERATED)
def test_an_altered_readme_is_reported(built, copy, folder):
    readme = copy / folder / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8") + "edited by hand\n", encoding="utf-8")
    assert any(f"{folder}/README.md" in problem for problem in sync.diff(copy, built))


def test_every_generated_readme_says_so(built):
    for folder in GENERATED:
        text = built[f"{folder}/README.md"].decode("utf-8")
        assert "scripts/gen_fixtures.py" in text
        assert "not be edited by hand" in text


def test_the_generator_writes_only_below_the_three_folders(built):
    assert {path.split("/")[0] for path in built} == set(GENERATED)
