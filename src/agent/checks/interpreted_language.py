import re
from collections.abc import Iterable, Mapping
from typing import Any

from agent.checks.check import Check
from agent.checks.check_error import CheckError
from agent.checks.check_language import CheckLanguage
from agent.checks.interpreter import Interpreter
from agent.probes import FactCatalog, FactSpec, Value
from agent.results import CheckResult, Status, UnknownError, UnknownReason
from agent.snapshots import Snapshot

# A person approves a check by reading it (SRV-04), so none of it may be pushed out of sight.
MOST_SPACES = 40
MOST_BLANK_LINES = 2

# The parts of a source to find its decimal numbers among: texts, comments, octal numbers, names.
_TOKEN = re.compile(r'"[^"\n]*"|//[^\n]*|0o[0-7]+|[A-Za-z_]\w*|(?P<decimal>\d+)')

# What the interpreter's codes mean. `about` is a part of the check as it is written there.
REFUSALS = {
    "character": "{about} has no meaning here",
    "list": "A list cannot be compared: use .any or .all",
    "nested_walk": "One .any or .all cannot be inside another",
    "no_choice": "{about} is not one of the values this fact can have",
    "no_condition": "This is not true or false",
    "no_fact": "There is no fact {about} in the catalog",
    "no_list": "Only a list has .any and .all",
    "no_method": (
        "There is no .{about}: use .any, .all or .hasAnyBit. A fact is read by its whole name, as in"
        ' fact("telnet.port_open")'
    ),
    "no_name": "Nothing is named {about}",
    "no_number": "Only a number can be ordered or tested for bits",
    "number": "{about} is not a number: write 416, -1 or 0o640, with at most 18 digits",
    "reserved": "{about} is a word of the language and cannot name a value",
    "taken": "The name {about} is already used",
    "text_open": "This text has no closing quote on its line",
    "too_deep": "Parentheses, ! and lambdas are nested too deeply",
    "too_long": "The check is too long",
    "unexpected": "{about} was not expected here",
    "unseen": "There is a character here that nobody can see",
    "version": "{about} is a version: checks cannot compare versions, matching does (VUL-01)",
    "wrong_value": "This cannot be compared with {about}, which is of another type",
}


class InterpretedLanguage(CheckLanguage):
    """The check language, judged by the interpreter written and proved in Lean (CHK-03).

    The interpreter gets the check and only the facts it names, never the whole snapshot. Which
    type a fact has comes from the catalog.
    """

    def __init__(self, interpreter: Interpreter, catalog: FactCatalog) -> None:
        self.interpreter = interpreter
        self.catalog = catalog

    def validate(self, source: str, facts: Mapping[str, FactSpec]) -> None:
        _check_layout(source)
        named = _named(source, facts.values())
        self._ask(source, named)
        _check_modes(source, named)

    def evaluate(self, check: Check, snapshot: Snapshot) -> CheckResult:
        specs = _named(check.source, self.catalog.all())
        values = {s.name: snapshot.facts[s.name] for s in specs if s.name in snapshot.facts}
        for spec in specs:
            if spec.name in values and not spec.accepts(values[spec.name]):
                raise CheckError(f"Fact {spec.name} holds a value of another type than its entry")
        answer = self._ask(check.source, specs, values)
        if name := answer.get("unfit"):
            raise CheckError(f"Fact {name} is longer than a check may read")
        match answer.get("verdict"):
            case "vulnerable":
                status = Status.VULNERABLE
            case "ok":
                status = Status.OK
            case "unknown":
                raise _unknown(check, snapshot, answer["unread"])
            case _:
                raise CheckError("The check interpreter gave no verdict")
        return CheckResult(snapshot.server, check.name, status, version=check.version)

    def _ask(
        self, source: str, specs: list[FactSpec], values: Mapping[str, Value] | None = None
    ) -> dict[str, Any]:
        request: dict[str, Any] = {
            "source": source,
            "catalog": [
                {"name": s.name, "type": s.type, "many": s.many, "choices": s.choices}
                for s in specs
            ],
        }
        if values is not None:
            request["facts"] = values
        answer = self.interpreter.ask(request)
        if refused := answer.get("refused"):
            said = REFUSALS[refused["code"]].format(about=refused["about"][:80])
            raise CheckError(f"Line {refused['line']}, column {refused['column']}: {said}")
        return answer


def _check_layout(source: str) -> None:
    """Raise CheckError if gaps in the source could keep a part of it out of sight."""
    blank = 0
    for number, line in enumerate(source.split("\n"), start=1):
        blank = 0 if line.strip() else blank + 1
        if blank > MOST_BLANK_LINES:
            raise CheckError(f"Line {number}: at most {MOST_BLANK_LINES} empty lines in a row")
        if " " * (MOST_SPACES + 1) in line.expandtabs():
            raise CheckError(f"Line {number}: at most {MOST_SPACES} spaces in a row")


def _check_modes(source: str, named: Iterable[FactSpec]) -> None:
    """Raise CheckError if a check that reads a file's mode has a decimal number in it.

    A mode of 0644 is the number 420. A check that compares it with 640, tried on examples with
    the same mistake, would pass them and then call a file everyone may write safe (AGT-04).
    """
    mode = next((spec.name for spec in named if spec.octal), None)
    if mode is None:
        return
    for number, line in enumerate(source.split("\n"), start=1):
        for token in _TOKEN.finditer(line):
            written = token["decimal"]
            if written and int(written) > 7:
                raise CheckError(
                    f"Line {number}, column {token.start() + 1}: {mode} holds permission bits, so"
                    f" write {written} in octal, as in 0o640"
                )


def _named(source: str, specs: Iterable[FactSpec]) -> list[FactSpec]:
    """The entries a check may name. Texts have no escapes, so a name in use is in the source as
    it is. One that is there for another reason, as in a comment, does no harm."""
    return [spec for spec in specs if f'"{spec.name}"' in source]


def _unknown(check: Check, snapshot: Snapshot, unread: list[str]) -> UnknownError:
    """The first fact that kept the check from a verdict, with the reason it was not read, and the
    names of the others. With none, the check itself said `unknown` (CHK-04)."""
    if not unread:
        return UnknownError(check.name, UnknownReason.UNDECIDED)
    first, *others = unread
    missing = snapshot.missing.get(first)
    reason = missing.reason if missing else UnknownReason.NOT_COLLECTED
    return UnknownError(first, reason, f"also not read: {', '.join(others)}" if others else "")
