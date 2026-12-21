"""CHK-03, CHK-04: what a check means, and how one that means nothing is refused."""

import itertools
import json
from datetime import UTC, datetime
from unittest.mock import create_autospec

import pytest

from agent.checks import (
    Author,
    Check,
    CheckError,
    CheckExample,
    InterpretedLanguage,
    Interpreter,
)
from agent.probes import FactCatalog, FactSpec, FactType
from agent.results import Status, Unknown, UnknownError, UnknownReason
from agent.snapshots import Snapshot

WHEN = datetime(2026, 12, 21, tzinfo=UTC)


def spec(name, kind, *choices, many=False):
    return FactSpec(name, "file", "/x", kind, choices=choices, many=many, reason="x")


SPECS = [
    spec("a", FactType.BOOLEAN),
    spec("b", FactType.BOOLEAN),
    spec("n", FactType.NUMBER),
    spec("t", FactType.TEXT),
    spec("c", FactType.CHOICE, "yes", "no"),
    spec("v", FactType.VERSION),
    spec("list", FactType.TEXT, many=True),
    spec("flags", FactType.BOOLEAN, many=True),
    spec("ports", FactType.NUMBER, many=True),
    spec("modes", FactType.CHOICE, "yes", "no", many=True),
]
CATALOG = {each.name: each for each in SPECS}


@pytest.fixture
def judge(language):
    """Judge a source on facts: True for vulnerable, False for OK, and None for unknown."""
    real = language(*SPECS)

    def run(source, **facts):
        try:
            result = real.evaluate(
                Check("x", source, Author.ADMIN), Snapshot("web1", WHEN, facts=facts)
            )
        except UnknownError:
            return None
        return result.status is Status.VULNERABLE

    return run


@pytest.fixture
def refused(language):
    def run(source):
        with pytest.raises(CheckError) as error:
            language(*SPECS).validate(source, CATALOG)
        return str(error.value)

    return run


def both(a, b):
    return False if a is False or b is False else None if None in (a, b) else True


def test_operators_follow_the_tables(judge):
    """CHK-04: with a fact not read, a side that settles the verdict still does."""
    for a, b in itertools.product((True, False, None), repeat=2):
        facts = {name: value for name, value in (("a", a), ("b", b)) if value is not None}
        opposite = {name: not value for name, value in facts.items()}
        assert judge('fact("a") && fact("b")', **facts) is both(a, b)
        either = judge('fact("a") || fact("b")', **opposite)
        assert either is (None if both(a, b) is None else not both(a, b))
        assert judge('!fact("a")', **opposite) is a


@pytest.mark.parametrize(
    ("source", "facts", "verdict"),
    [
        # && binds tighter than ||, and ! tighter than a comparison.
        ("true || true && false", {}, True),
        ("(true || true) && false", {}, False),
        ("!true || true", {}, True),
        ('!fact("a") == true', {"a": False}, True),
        # Numbers.
        ('fact("n") < 3', {"n": 3}, False),
        ('fact("n") <= 3', {"n": 3}, True),
        ('fact("n") > 3', {"n": 3}, False),
        ('fact("n") >= 3', {"n": 3}, True),
        ('fact("n") >= -1', {"n": -1}, True),
        ('fact("n") == 0o640', {"n": 416}, True),
        ('fact("n") in [1, -2, 0o10]', {"n": 8}, True),
        ('fact("n").hasAnyBit(0o022)', {"n": 0o644}, False),
        ('fact("n").hasAnyBit(0o022)', {"n": 0o664}, True),
        ('fact("n").hasAnyBit(2)', {"n": -1}, True),
        ('fact("n").hasAnyBit(1)', {"n": -2}, False),
        # Text, compared as it is.
        ('fact("t") == "Root"', {"t": "root"}, False),
        ('fact("t") != "한글 😀"', {"t": "한글 😀"}, False),
        ('fact("t") in ["a", "b"]', {"t": "b"}, True),
        ('fact("t") == "// not a comment"', {"t": "// not a comment"}, True),
        ('fact("c") != "yes"', {"c": "no"}, True),
        ('fact("a") != true', {"a": False}, True),
        # Lists: an empty one has no item that is, and none that is not.
        ('fact("list").any(x => x == "a")', {"list": ()}, False),
        ('fact("list").all(x => x == "a")', {"list": ()}, True),
        ('fact("list").all(x => x == "a")', {"list": ("a", "b")}, False),
        ('fact("flags").any(x => x)', {"flags": (False, True)}, True),
        ('fact("ports").all(p => p < 1024)', {"ports": (22, 80)}, True),
        ('fact("modes").any(m => m == "yes")', {"modes": ("no",)}, False),
        ('fact("list").any(x => x == "a" || fact("a"))', {"list": ("b", "a")}, True),
        ('fact("list").any(x => x == "a" || fact("a"))', {"list": ("b",)}, None),
        ('fact("list").any(x => fact("a"))', {"list": ()}, False),
        # Names.
        ('let on = fact("a"); let off = !on; on && !off', {"a": True}, True),
        (
            'let l = fact("list"); l.any(x => x == "a") && l.any(y => y == "b")',
            {"list": "ab"},
            True,
        ),
        ('let bad = "root"; fact("t") == "root" // bad', {"t": "root"}, True),
        # The check's own unknown.
        ("unknown", {}, None),
        ('unknown || fact("a")', {"a": True}, True),
        ('unknown && fact("a")', {"a": False}, False),
    ],
)
def test_meaning(judge, refused, source, facts, verdict):
    if source.startswith("let bad"):  # A value can only come from a fact.
        assert "was not expected here" in refused(source)
        return
    if facts.get("list") == "ab":
        facts = {"list": ("a", "b")}
    assert judge(source, **facts) is verdict


def test_filling_in_what_was_not_read_never_changes_a_verdict(judge):
    """CHK-04, and proved in Lean: here on the program that runs."""
    source = '(fact("a") || fact("n") > 3) && fact("list").all(x => x != "a" || fact("b"))'
    values = {"a": (True, False), "n": (3, 4), "list": ((), ("a",)), "b": (True, False)}
    settled = 0
    for hidden in itertools.combinations(values, 2):
        shown = [name for name in values if name not in hidden]
        for known in itertools.product(*(values[name] for name in shown)):
            facts = dict(zip(shown, known, strict=True))
            if (verdict := judge(source, **facts)) is None:
                continue
            settled += 1
            for filled in itertools.product(*(values[name] for name in hidden)):
                assert judge(source, **facts, **dict(zip(hidden, filled, strict=True))) is verdict
    assert settled > 0


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ('fact("a") &&\n  fact("A")', "Line 2, column 3: There is no fact A in the catalog"),
        ('fact("v") == "1"', "Line 1, column 1: v is a version"),
        ('fact("c") == "Yes"', 'Line 1, column 11: "Yes" is not one of the values'),
        ('fact("modes").any(m => m == "Yes")', '"Yes" is not one of the values'),
        ('let c = fact("c"); c == "Yes"', '"Yes" is not one of the values'),
        ('fact("a") == "yes"', 'This cannot be compared with "yes"'),
        ('fact("n") < "3"', 'This cannot be compared with "3"'),
        ('fact("t") < 3', "Only a number can be ordered"),
        ('fact("t").hasAnyBit(1)', "Only a number can be ordered or tested"),
        ('fact("list") == "a"', "A list cannot be compared"),
        ('fact("t").any(x => true)', "Only a list has .any and .all"),
        ('fact("list")', "This is not true or false"),
        ('fact("n") && true', "Line 1, column 1: This is not true or false"),
        ('fact("list").any(x => x)', "Line 1, column 23: This is not true or false"),
        ('fact("list").any(x => fact("list").any(y => true))', "cannot be inside another"),
        ('fact("list").length', "There is no .length"),
        ("a", "Nothing is named a"),
        ('fact("list").any(x => true) && x', "Nothing is named x"),
        ("let a = true; let a = false; a", "Line 1, column 19: The name a is already used"),
        ('let x = true; fact("list").any(x => x)', "The name x is already used"),
        ("let param = true; param", "param is a word of the language"),
        ("let fact = true; fact", "fact is a word of the language"),
        ('fact("a") == fact("b")', "fact was not expected here"),
        ('fact("t") in []', "] was not expected here"),
        ("true true", "Line 1, column 6: true was not expected here"),
        ("", "Line 1, column 1: the end was not expected here"),
        ("let a = true;", "the end was not expected here"),
        ("true & false", "& has no meaning here"),
        ('fact("t") == "a\n"', "Line 1, column 14: This text has no closing quote"),
        ('fact("n") == 0o8', "0o8 is not a number"),
        ('fact("n") == 1e3', "1e3 is not a number"),
        ('fact("n") == 1234567890123456789', "at most 18 digits"),
        ("(" * 33 + "true" + ")" * 33, "nested too deeply"),
        ("!" * 33 + "true", "nested too deeply"),
        ("true //" + "x" * 4090, "The check is too long"),
    ],
)
def test_invalid_check_is_refused_with_its_place(refused, source, message):
    assert message in refused(source)


@pytest.mark.parametrize(
    "hidden", ["\u202e", "\u200b", "\u2066", "\U000e0041", "\x00", "\x1b", "\r", "\ufeff", "\x85"]
)
def test_check_holds_nothing_a_reader_cannot_see(refused, hidden):
    """SRV-04: an administrator approves a check by reading it, comments included."""
    assert refused(f"true\n// {hidden}") == (
        "Line 2, column 4: There is a character here that nobody can see"
    )


def test_checks_at_the_limits_are_judged(judge, refused):
    assert judge("(" * 32 + "true" + ")" * 32) is True
    assert judge("true" + " && true" * 511) is True
    longest = 'fact("list").any(x => x in ["a"' + ', "a"' * 800 + "])"
    assert judge(longest, list=("b",) * 10_000) is False


def test_the_largest_request_fits_in_the_memory_limit(interpreter):
    """The limit is for what goes wrong: a check within the bounds never meets it."""
    names = [f"f{number}" for number in range(80)]
    request = {
        "source": " || ".join(f'fact("{name}").any(x => x == "a")' for name in names),
        "catalog": [{"name": n, "type": "text", "many": True, "choices": []} for n in names],
        "facts": {name: ["bc"] * 8_000 for name in names},
    }
    assert 3_500_000 < len(json.dumps(request)) < 4 * 1024**2
    assert interpreter.ask(request) == {"verdict": "ok"}


@pytest.mark.parametrize("facts", [{"list": ("a",) * 10_001}, {"list": ("a" * 4097,)}])
def test_fact_over_the_limits_is_an_error_without_its_value(judge, facts):
    with pytest.raises(CheckError) as error:
        judge('fact("list").any(x => x == "a")', **facts)
    assert str(error.value) == "Fact list is longer than a check may read"


def test_unknown_tells_the_first_fact_in_the_way_and_names_the_others(language):
    """CHK-04: the reason is the snapshot's, and a fact that did not matter is not named."""
    root = Unknown("b", UnknownReason.ROOT_REQUIRED, "a detail")
    snapshot = Snapshot("web1", WHEN, facts={"a": True}, missing={"b": root})
    source = (
        'let later = fact("n") > 1; let first = fact("b");'
        'first && later && fact("list").any(x => x == "a") && (fact("a") || fact("t") == "x")'
    )
    with pytest.raises(UnknownError) as error:
        language(*SPECS).evaluate(Check("x", source, Author.ADMIN), snapshot)
    assert error.value.unknown == Unknown(
        "n", UnknownReason.NOT_COLLECTED, "also not read: b, list"
    )
    with pytest.raises(UnknownError) as error:
        language(*SPECS).evaluate(Check("x", 'fact("b")', Author.ADMIN), snapshot)
    assert error.value.unknown == Unknown("b", UnknownReason.ROOT_REQUIRED)


def test_check_that_says_unknown_is_told_apart(language):
    with pytest.raises(UnknownError) as error:
        language().evaluate(Check("mine", "unknown", Author.ADMIN), Snapshot("web1", WHEN))
    assert error.value.unknown == Unknown("mine", UnknownReason.UNDECIDED)


def test_examples_are_verified_with_the_interpreter(language):
    """AGT-04"""
    real = language(*SPECS)
    check = Check("x", 'fact("a")', Author.MODEL)
    vulnerable = CheckExample.from_model(Status.VULNERABLE, {"facts": {"a": True}}, CATALOG)
    safe = CheckExample.from_model(Status.OK, {"facts": {"a": False}}, CATALOG)
    real.verify(check, [vulnerable, safe])
    with pytest.raises(CheckError, match="Example 1 should be vulnerable, not ok"):
        real.verify(Check("x", '!fact("a")', Author.MODEL), [vulnerable, safe])


def test_an_example_says_which_fact_it_lacks(language):
    """AGT-01: the model has to know what to add."""
    real = language(*SPECS)
    check = Check("x", 'fact("a") && fact("b")', Author.MODEL)
    examples = [
        CheckExample.from_model(Status.VULNERABLE, {"facts": {"a": True}}, CATALOG),
        CheckExample.from_model(Status.OK, {"facts": {"a": False}}, CATALOG),
    ]
    with pytest.raises(CheckError) as error:
        real.verify(check, examples)
    assert str(error.value) == "Example 1 could not be checked: it has no b"


MODE = FactSpec("shadow.mode", "file", "/etc/shadow", FactType.NUMBER, key="mode")
MODES = {MODE.name: MODE, **CATALOG}


@pytest.mark.parametrize(
    ("source", "written"),
    [
        ('fact("shadow.mode") > 640', "Line 1, column 23: {}, so write 640 in"),
        ('fact("shadow.mode") > 0640', "Line 1, column 23: {}, so write 0640 in"),
        ('fact("shadow.mode").hasAnyBit(137)', "Line 1, column 31: {}, so write 137 in"),
        ('fact("shadow.mode") in [0o600, 640]', "Line 1, column 32: {}, so write 640 in"),
        ('let m = fact("shadow.mode"); // at most 640\n(m) != 640', "Line 2, column 8: {}, so"),
        # 416 is right, but the administrator who reads it cannot see that it is 0640.
        ('fact("shadow.mode") > 416', "Line 1, column 23: {}, so write 416 in"),
    ],
)
def test_a_mode_is_compared_only_with_octal_numbers(language, source, written):
    """AGT-04: examples with the same mistake would pass, and the check then call 0666 safe."""
    with pytest.raises(CheckError) as error:
        language(*MODES.values()).validate(source, MODES)
    said = written.format("shadow.mode holds permission bits")
    assert str(error.value).startswith(said) and str(error.value).endswith("octal, as in 0o640")


@pytest.mark.parametrize(
    "source",
    [
        'fact("shadow.mode").hasAnyBit(0o7137) // more than 640',
        'fact("shadow.mode") != 0 || fact("t") == "640"',
        'let m640 = fact("shadow.mode"); m640 in [0o600, 0o400, 7]',
        # No mode is read, so its numbers are any numbers.
        'fact("n") > 640',
    ],
)
def test_other_numbers_stay_as_they_are(language, source):
    language(*MODES.values()).validate(source, MODES)


@pytest.fixture
def faked():
    interpreter = create_autospec(Interpreter, instance=True)
    interpreter.ask.return_value = {"verdict": "ok"}
    catalog = create_autospec(FactCatalog, instance=True)
    catalog.all.return_value = SPECS
    return InterpretedLanguage(interpreter, catalog)


def test_only_facts_the_check_names_are_sent(faked):
    snapshot = Snapshot("web1", WHEN, facts={"a": True, "t": "hunter2"})
    faked.evaluate(Check("x", 'fact("a") || fact("n") > 1', Author.ADMIN), snapshot)
    [request] = faked.interpreter.ask.call_args.args
    assert request == {
        "source": 'fact("a") || fact("n") > 1',
        "catalog": [
            {"name": "a", "type": "boolean", "many": False, "choices": ()},
            {"name": "n", "type": "number", "many": False, "choices": ()},
        ],
        "facts": {"a": True},
    }


def test_value_of_another_type_than_its_entry_is_not_judged(faked):
    with pytest.raises(CheckError) as error:
        faked.evaluate(
            Check("x", 'fact("a")', Author.ADMIN), Snapshot("web1", WHEN, facts={"a": "hunter2"})
        )
    assert str(error.value) == "Fact a holds a value of another type than its entry"
    faked.interpreter.ask.assert_not_called()


def test_without_an_interpreter_examples_do_not_pass(faked):
    """A failure is no verdict: it neither passes an example nor becomes OK."""
    faked.interpreter.ask.side_effect = CheckError("The check interpreter is not built")
    snapshot = Snapshot("example", WHEN)
    with pytest.raises(CheckError, match="not built"):
        faked.verify(
            Check("x", "true", Author.MODEL),
            [CheckExample(Status.VULNERABLE, snapshot), CheckExample(Status.OK, snapshot)],
        )


@pytest.mark.parametrize("answer", [{}, {"verdict": "fine"}])
def test_strange_answer_is_no_verdict(faked, answer):
    faked.interpreter.ask.return_value = answer
    with pytest.raises(CheckError, match="gave no verdict"):
        faked.evaluate(Check("x", "true", Author.ADMIN), Snapshot("web1", WHEN))


@pytest.mark.parametrize(
    ("source", "said"),
    [
        (f'fact("a"){" " * 41}|| true', "Line 1: at most 40 spaces in a row"),
        ('fact("a")\t\t\t\t\t\t|| true', "Line 1: at most 40 spaces in a row"),
        (f'fact("a") //{" " * 200}x', "Line 1: at most 40 spaces in a row"),
        ('fact("a")\n\n \n\t\n|| true', "Line 4: at most 2 empty lines in a row"),
    ],
)
def test_gaps_that_could_hide_a_part_of_a_check_are_refused(refused, source, said):
    """SRV-04: a person approves a check by reading all of it."""
    assert refused(source) == said


def test_usual_layout_is_kept(language):
    source = f'// {"=" * 200}\n\n\nfact("a")\n{" " * 40}|| fact("b")\n'
    language(*SPECS).validate(source, CATALOG)
