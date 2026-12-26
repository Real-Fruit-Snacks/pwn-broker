"""Say whether a CI run has to work a whole box in Kali.

    kali-needed.py <base commit>

<base commit> is the last commit the kali job is known to be right for; an empty one, or one
this checkout does not have, means the job is needed. The answer goes to stdout with its reason,
and to $GITHUB_OUTPUT as kali=true or kali=false. Only the documentation is left out, so a new
kind of file counts until it is named here.
"""

import os
import subprocess
import sys

# what the installed app and the cycle do not use. Of these files the release file holds only the
# README's text, in the wheel's metadata. The tests count, because the job runs the suite on Kali's
# own Python, and LICENSE does, because the release file carries it.
LEFT_OUT_FOLDERS = ("docs/", ".github/ISSUE_TEMPLATE/")
LEFT_OUT_FILES = {
    ".github/pull_request_template.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "README.md",
    "SECURITY.md",
}


def counts(path: str) -> bool:
    """Whether a change to this file can change what the kali job finds."""
    return path not in LEFT_OUT_FILES and not path.startswith(LEFT_OUT_FOLDERS)


def changed_since(base: str) -> list[str] | None:
    """The files that differ from the base commit; None when it is not in this checkout."""
    known = subprocess.run(
        ["git", "cat-file", "-e", f"{base}^{{commit}}"], capture_output=True, check=False
    )
    if known.returncode != 0:
        return None
    # without rename detection, so a file moved into docs/ is listed under its old name too
    out = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD"],
        capture_output=True, check=True,
    ).stdout
    return [name for name in out.decode("utf-8", "surrogateescape").split("\0") if name]


def decide(base: str) -> tuple[bool, str]:
    if not base:
        return True, "no earlier commit to compare with"
    changed = changed_since(base)
    if changed is None:
        return True, f"{base} is not in this checkout"
    for path in changed:
        if counts(path):
            return True, f"{path} changed since {base[:12]}"
    return False, f"nothing but documentation changed since {base[:12]}"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    needed, why = decide(argv[0])
    print(f"ok    the kali job is {'needed' if needed else 'not needed'}: {why}")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as out:
            out.write(f"kali={'true' if needed else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
