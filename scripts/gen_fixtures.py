"""Write or check the generated conformance fixtures (csrs, certs, expected).

    python scripts/gen_fixtures.py sync     write every fixture
    python scripts/gen_fixtures.py check    exit 1 if any file differs or is not produced

Dev tooling. The generated folders sit at the repository root.
"""

import argparse
import sys
from pathlib import Path

from fixture_gen import sync

ROOT = Path(__file__).resolve().parents[1]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("sync", "check"))
    command = parser.parse_args(argv).command
    files = sync.build()
    if command == "sync":
        sync.write(ROOT, files)
    problems = sync.diff(ROOT, files)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
