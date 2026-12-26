""".github/scripts/kali-needed.py, run in a small repository of its own."""

import importlib.util
import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / ".github" / "scripts" / "kali-needed.py"

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None or not SCRIPT.is_file(), reason="needs git and the CI scripts"
)


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("kali_needed", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(folder: Path, *args: str) -> str:
    # none of the machine's own settings: no signing, no hooks, no line-ending conversion
    env = {
        **{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    done = subprocess.run(
        ["git", *args], cwd=folder, env=env, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def commit(folder: Path, *paths: str) -> None:
    for path in paths:
        file = folder / path
        file.parent.mkdir(parents=True, exist_ok=True)
        with file.open("a", encoding="utf-8") as out:
            out.write("a line\n")
    git(folder, "add", "-A")
    git(folder, "commit", "-q", "-m", "x")


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    """A checkout with one commit, as the current folder, and that commit's id."""
    folder = tmp_path / "broker"
    folder.mkdir()
    git(folder, "init", "-q")
    commit(folder, "src/pwn_broker/cli.py", "README.md", "docs/guide.md")
    monkeypatch.chdir(folder)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    return folder, git(folder, "rev-parse", "HEAD")


def test_a_change_to_the_documentation_alone_does_not_need_kali(script, checkout):
    folder, base = checkout
    commit(folder, "README.md", "docs/guide.md", "docs/index.html", "CHANGELOG.md")
    assert script.decide(base) == (False, f"nothing but documentation changed since {base[:12]}")


@pytest.mark.parametrize("path", [
    "src/pwn_broker/cli.py", "src/pwn_broker/data/notes.md", "install.sh", "pyproject.toml",
    "release/build.py", "release/pins.toml", "tests/test_cli.py", "LICENSE",
    ".github/workflows/ci.yml", ".github/scripts/kali-cycle.sh", ".gitattributes", "a-new-kind-of-file",
])
def test_every_other_file_counts(script, path):
    assert script.counts(path)


def test_a_change_two_commits_back_still_needs_it(script, checkout):
    # a push whose run was cancelled or failed leaves its commits to the next one
    folder, base = checkout
    commit(folder, "install.sh")
    commit(folder, "README.md")
    assert script.decide(base) == (True, f"install.sh changed since {base[:12]}")


def test_a_file_moved_into_the_documentation_needs_it(script, checkout):
    folder, base = checkout
    git(folder, "mv", "src/pwn_broker/cli.py", "docs/cli.py")
    git(folder, "commit", "-q", "-m", "x")
    assert script.decide(base) == (True, f"src/pwn_broker/cli.py changed since {base[:12]}")


@pytest.mark.parametrize("base", ["", "0" * 40, "1" * 40])
def test_an_unknown_base_needs_it(script, checkout, base):
    assert script.decide(base)[0] is True


@pytest.mark.parametrize(("path", "answer"), [("docs/guide.md", "false"), ("install.sh", "true")])
def test_the_answer_goes_to_the_jobs_output(script, checkout, tmp_path, monkeypatch, capsys, path, answer):
    folder, base = checkout
    commit(folder, path)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output.txt"))
    assert script.main([base]) == 0
    assert (tmp_path / "output.txt").read_text(encoding="utf-8") == f"kali={answer}\n"
    assert capsys.readouterr().out.startswith("ok    the kali job is ")


def test_a_merge_and_a_deleted_file_count(script, checkout):
    folder, base = checkout
    main = git(folder, "branch", "--show-current")
    git(folder, "switch", "-q", "-c", "work")
    git(folder, "rm", "-q", "src/pwn_broker/cli.py")
    git(folder, "commit", "-q", "-m", "x")
    git(folder, "switch", "-q", main)
    commit(folder, "README.md")
    git(folder, "merge", "-q", "--no-ff", "-m", "x", "work")
    assert script.decide(base) == (True, f"src/pwn_broker/cli.py changed since {base[:12]}")
    # a pull request's run compares its merge commit with the first parent, the branch it goes to
    assert script.decide(git(folder, "rev-parse", "HEAD^1"))[0] is True


def test_the_workflow_runs_the_job_unless_the_answer_is_no():
    text = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    changes, kali = text.split("\n  changes:\n")[1].split("\n  kali:\n")
    # the script writes kali=..., the step is named decide, and the job hands that on
    assert "      kali: ${{ steps.decide.outputs.kali }}\n" in changes
    # Every line, because each picks the commit to compare with, and a later one than the commit
    # that passed would skip the job: only a push whose whole run passed is known to be right.
    assert textwrap.dedent(changes.split("        run: |\n")[1]).strip() == textwrap.dedent("""
        case "$EVENT" in
          pull_request)
            base="$(git rev-parse 'HEAD^1')" ;;
          push)
            base="$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs?branch=main&event=push&status=success&per_page=1" \\
              --jq '.workflow_runs[0].head_sha // empty')" ;;
          *)
            base="" ;;
        esac
        python .github/scripts/kali-needed.py "$base"
    """).strip()
    assert "        id: decide\n" in changes and "          EVENT: ${{ github.event_name }}\n" in changes
    job = kali.split("    steps:\n")[0]
    assert "    needs: [release-file, changes]\n" in job
    # a name that is misspelt here or above gives an empty answer, and that must not skip the job
    assert "    if: needs.changes.outputs.kali != 'false'\n" in job
