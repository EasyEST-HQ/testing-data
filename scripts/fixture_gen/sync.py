"""Build the fixture files, write them, and compare them with what is on disk."""

from pathlib import Path

from . import model, render
from .cases import ALL


def build():
    model.validate(ALL)
    return render.files(ALL)


def _target(root, path):
    relative = Path(path)
    if relative.is_absolute() or ".." in relative.parts or relative.parts[0] not in render.FOLDERS:
        raise ValueError(f"refusing to write outside the generated folders: {path}")
    return Path(root) / relative


def write(root, files):
    for path, data in files.items():
        target = _target(root, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def diff(root, files):
    """The problems found: a file that differs or is missing, and a file no case produces."""
    problems = []
    for path, data in sorted(files.items()):
        target = _target(root, path)
        if not target.is_file():
            problems.append(f"missing: {path}")
        elif target.read_bytes() != data:
            problems.append(f"differs: {path}")
    for folder in render.FOLDERS:
        for found in sorted((Path(root) / folder).glob("*")):
            if f"{folder}/{found.name}" not in files:
                problems.append(f"orphan: {folder}/{found.name}")
    return problems
