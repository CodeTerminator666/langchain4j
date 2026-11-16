"""
Checks that no workflow or local action uploads an artifact with actions/upload-artifact directly: every upload goes
through the .github/actions/remove-secrets action, which removes secrets from the files first and uploads them only
if that worked. GitHub masks secrets in job logs, but not in artifacts, and the artifacts of a public repository can
be downloaded by anyone.

Usage, from the root of this repository:
    python3 .github/scripts/check-artifact-uploads.py
"""

import glob
import re
import sys

UPLOAD = re.compile(r"\bactions/upload-artifact@")
ALLOWED = ".github/actions/remove-secrets/action.yml"


def main():
    paths = glob.glob(".github/workflows/*.y*ml") + glob.glob(".github/actions/**/*.y*ml", recursive=True)
    found = []
    for path in sorted(set(paths) - {ALLOWED}):
        with open(path) as f:
            for number, line in enumerate(f, start=1):
                if UPLOAD.search(line.split("#", 1)[0]):
                    found.append(f"{path}:{number}: uploads an artifact directly; use ./.github/actions/remove-secrets "
                                 "with name and path instead")
    for problem in found:
        print(f"::error::{problem}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
