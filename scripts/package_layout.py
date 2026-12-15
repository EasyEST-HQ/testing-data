"""Check VERSION and the package layer file list, as specs/release-from-release-repository.md sets.

    python scripts/package_layout.py check    exit 1 if VERSION is not X.Y.Z or a root entry
                                              is in neither list

EasyEST-HQ/release packs the LAYER entries, at the pinned commit, into testing-data.tar.gz. A new
root entry fails this check until it is added to LAYER or EXCLUDED, so nothing joins or leaves
the package unreviewed.
"""

import argparse
import re
import subprocess  # noqa: S404 - git, with an argument list
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Packed into the layer.
LAYER = (
    "certs",
    "csrs",
    "dictionary",
    "examples",
    "expected",
    "policies",
    "names.yaml",
    "README.md",
)

# Left out of the layer: the spec's list, then tooling configuration and the version source.
EXCLUDED = (
    "scripts",
    "tests",
    "archive",
    "specs",
    "pyproject.toml",
    ".github",
    ".gitignore",
    ".markdownlint.yaml",
    ".pre-commit-config.yaml",
    ".secrets.baseline",
    ".yamllint",
    "VERSION",
)

# The same rule as EasyEST-HQ/release scripts/source/resolve.sh, with one line and a newline.
VERSION_LINE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\n")


def version_problems(text):
    """Return the problems with the text of VERSION: empty when it is one X.Y.Z line."""
    if VERSION_LINE.fullmatch(text):
        return []
    return [f"VERSION: not one X.Y.Z line ending in a newline: {text!r}"]


def entry_problems(entries):
    """Return the problems with the root entries: one in neither list, or a LAYER one missing."""
    entries = set(entries)
    known = set(LAYER) | set(EXCLUDED)
    problems = [
        f"{entry}: root entry in neither LAYER nor EXCLUDED of scripts/package_layout.py"
        for entry in sorted(entries - known)
    ]
    problems += [
        f"{entry}: LAYER entry missing from the tree" for entry in LAYER if entry not in entries
    ]
    return problems


def root_entries(root=ROOT):
    """Return the top-level names git tracks: the tree a release packs, not local leftovers."""
    listing = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "ls-files", "-z"],  # noqa: S607
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8")
    return sorted({path.split("/", 1)[0] for path in listing.split("\0") if path})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("check",))
    parser.parse_args(argv)
    version = ROOT / "VERSION"
    text = version.read_text(encoding="utf-8") if version.is_file() else ""
    problems = version_problems(text) + entry_problems(root_entries())
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
