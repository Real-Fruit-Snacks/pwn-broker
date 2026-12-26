"""The project page loads the files it names, each under the first digits of its SHA-256."""

import hashlib
import re
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parent.parent / "docs"
PAGE = (DOCS / "index.html").read_text(encoding="utf-8")


def test_each_stylesheet_and_script_is_named_by_its_content():
    # a browser that has yesterday's file must not use it with today's page
    named = re.findall(r'<(?:link rel="stylesheet" href|script src)="([^"]+)"', PAGE)
    assert [name.partition("?")[0] for name in named] == [
        "rfs.css", "rfs-components.css", "styles.css", "script.js",
    ]
    for name in named:
        file, _, query = name.partition("?")
        # as git stores it, so a checkout with Windows line endings gives the same digits
        content = (DOCS / file).read_text(encoding="utf-8").encode("utf-8")
        assert query == "v=" + hashlib.sha256(content).hexdigest()[:12], file


@pytest.mark.skipif(not (DOCS / "fonts").is_dir(), reason="a source archive leaves the artwork out")
def test_every_local_file_the_page_and_its_sheet_name_is_there():
    named = re.findall(r'(?:href|src)="(?!https?:|#|mailto:|\./)([^"]+)"', PAGE)
    named += re.findall(r"url\(([^)]+)\)", (DOCS / "styles.css").read_text(encoding="utf-8"))
    assert "favicon.ico" in named
    for name in named:
        path, _, fragment = name.partition("#")
        file = DOCS / path.partition("?")[0]
        assert file.is_file(), name
        if fragment:
            assert f'id="{fragment}"' in file.read_text(encoding="utf-8"), name


def test_the_brand_stylesheets_are_the_same_kit():
    kit = (DOCS / "rfs-components.css").read_text(encoding="utf-8").split("\n", 1)[0]
    version = re.search(r"Kit (v[0-9.]+[0-9])", kit)
    assert version
    notes = (DOCS / "page-design.md").read_text(encoding="utf-8")
    assert f"rfs-brand {version[1]}," in notes
