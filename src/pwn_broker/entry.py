"""Where a launch starts. What only prints a few lines is answered here, before the rest of the app
is imported: that takes several times as long as Python itself does to start."""

import os
import sys
from pathlib import Path

from pwn_broker import __version__

HELP = (
    "pwn-broker                 open the menu, or the box you are inside",
    "pwn-broker new             start a new box",
    "pwn-broker import <file>   unpack an exported box",
    "pwn-broker resume [name]   reopen an active box",
)


def answer(argv: list[str]) -> tuple[str, ...] | None:
    """The lines --version, --help and -h print; None for anything else."""
    if argv == ["--version"]:
        return (f"pwn-broker {__version__}",)
    if argv in (["--help"], ["-h"]):
        return HELP
    return None


def main() -> int:
    lines = answer(sys.argv[1:])
    if lines is not None:
        from pwn_broker import config

        try:
            config.load(os.environ, Path.home())
        except config.ConfigError:
            pass  # a config.toml that cannot be read is reported by the app itself, below
        else:
            for line in lines:
                print(line)
            return 0
    from pwn_broker import cli

    return cli.main()
