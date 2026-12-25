"""What a launch imports: --version, --help and record start without what they do not use."""

import os
import subprocess
import sys

import pytest

from pwn_broker import __version__, entry

# each takes longer to import than all --version needs
HEAVY = ("prompt_toolkit", "rich", "pyte", "urllib.request", "pwn_broker.cli")


def _python(code: str, opt, *argv: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PWN_BROKER_OPT": str(opt)}
    return subprocess.run(
        [sys.executable, "-c", code, *argv], env=env, capture_output=True, text=True, timeout=60
    )


@pytest.mark.parametrize(
    ("option", "lines"),
    [("--version", (f"pwn-broker {__version__}",)), ("--help", entry.HELP), ("-h", entry.HELP)],
)
def test_version_and_help_import_nothing_heavy(option, lines, tmp_path):
    code = (
        "import sys; from pwn_broker.entry import main; status = main(); "
        f"print(*[m for m in {HEAVY} if m in sys.modules], file=sys.stderr); sys.exit(status)"
    )
    done = _python(code, tmp_path, option)
    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines() == list(lines)
    assert done.stderr.split() == []


def test_record_starts_without_prompt_toolkit(tmp_path):
    # record asks nothing when the target is known; only a question needs prompt_toolkit
    done = _python("import sys, pwn_broker.record; print('prompt_toolkit' in sys.modules)", tmp_path)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "False"


@pytest.mark.parametrize("option", ["--version", "--help"])
def test_a_config_that_cannot_be_read_is_still_reported(option, tmp_path):
    (tmp_path / "config.toml").write_text("home = [", encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-m", "pwn_broker", option],
        env={**os.environ, "PWN_BROKER_OPT": str(tmp_path)},
        capture_output=True, text=True, timeout=60,
    )
    assert done.returncode == 1
    assert done.stdout.lstrip().startswith("fail  ") and "config.toml" in done.stdout


def test_anything_else_goes_to_the_app(tmp_path):
    done = subprocess.run(
        [sys.executable, "-m", "pwn_broker", "--nope"],
        env={**os.environ, "PWN_BROKER_OPT": str(tmp_path)},
        capture_output=True, text=True, timeout=60,
    )
    assert done.returncode == 2
    assert done.stdout == "  fail  unknown option --nope, see pwn-broker --help\n"
