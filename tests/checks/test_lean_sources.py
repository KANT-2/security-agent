"""CHK-03: what the Lean sources must keep to. These read the files, so Lean is not needed."""

import json
import re
from pathlib import Path

import pytest

from agent.checks.interpreted_language import REFUSALS

LEAN = Path(__file__).parents[2] / "check-language"
SOURCES = {path.name: path.read_text() for path in sorted(LEAN.glob("CheckLanguage/*.lean"))}
COMMENT = re.compile(r"/-.*?-/|--[^\n]*", re.DOTALL)


@pytest.mark.parametrize("name", SOURCES)
def test_no_way_around_the_proofs_is_used(name):
    """Each of these lets code run that the proofs say nothing about."""
    code = COMMENT.sub("", SOURCES[name])
    words = "partial|unsafe|sorry|panic|implemented_by|extern|native_decide|axiom|admit_|opaque"
    assert re.findall(rf"\b(?:{words})\b|\w+!(?=\s|\()", code) == []


def test_axioms_of_every_result_are_pinned():
    """The build fails when a result comes to rest on another axiom, such as a missing proof."""
    results = (
        "vulnerable_stays",
        "ok_stays",
        "only_named_facts_matter",
        "unknown_has_true_reasons",
        "request_is_bounded",
    )
    for result in results:
        assert f"theorem {result} " in SOURCES["Proofs.lean"]
        assert (
            f"/-- info: 'CheckLanguage.{result}' depends on axioms: "
            "[propext, Classical.choice, Quot.sound] -/\n"
            f"#guard_msgs in #print axioms {result}\n"
        ) in SOURCES["Axioms.lean"]


def test_every_refusal_has_a_sentence():
    codes = {code for text in SOURCES.values() for code in re.findall(r'code := "(\w+)"', text)}
    assert codes == set(REFUSALS)


def test_lean_is_pinned_and_nothing_else_is_used():
    assert re.fullmatch(r"leanprover/lean4:v\d+\.\d+\.\d+\n", (LEAN / "lean-toolchain").read_text())
    assert json.loads((LEAN / "lake-manifest.json").read_text())["packages"] == []
