"""WEB-01: the page has its own words for every error a user can meet."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).parents[2]
CODE = re.compile(r"""\bcode="([^"]*)\"""")


def test_the_page_has_words_for_every_error_code():
    """The two are written apart: a code without words would show the English message."""
    source = ROOT / "src" / "agent"
    raised = {
        code for file in source.rglob("*.py") for code in CODE.findall(file.read_text("utf-8"))
    } - {""}
    words = json.loads((ROOT / "frontend/src/i18n/ko.json").read_text("utf-8"))["errors"]["codes"]
    assert raised == set(words)
    assert all(text.strip() for text in words.values())
