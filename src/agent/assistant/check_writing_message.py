from agent.assistant.check_writing_attempt import CheckWritingAttempt
from agent.assistant.check_writing_outcome import CheckWritingOutcome
from agent.assistant.check_writing_result import CheckWritingResult
from agent.assistant.classification_message import WHY_LEFT, count_of, group_of, on_one_line

# How an administrator gets from the message to the draft. The screen shows its verdicts, which the
# message never does.
_HOW = (
    "They judge nothing until an administrator tries and activates them, on the web page's list of"
    " drafts or with vuln-agent check."
)

_FAILURES = {
    CheckWritingOutcome.INVALID: "no check that passes its examples",
    CheckWritingOutcome.REFUSAL: "refusal",
}


def check_writing_message(result: CheckWritingResult, *, only_new: bool = False) -> str:
    """What came of writing checks, for the administrators (AGT-05 step 6), or "" for nothing.

    Like the classification's message, all of it comes from code: ids, the names code gave the
    drafts and counts. No text of the model is in it, neither its reason nor the names of facts it
    proposed. Nor is a draft's verdict on a server: the message may reach a model in the
    conversation that follows it, and only administrators see those (AGT-04, 2026-12-21).

    With `only_new`, what an earlier round found is left out.
    """
    shown = result.attempts if only_new else (*result.attempts, *result.earlier)
    asked = set(result.attempts)
    by_outcome: dict[CheckWritingOutcome, list[CheckWritingAttempt]] = {
        outcome: [attempt for attempt in shown if attempt.outcome is outcome]
        for outcome in CheckWritingOutcome
    }
    # A failed one is asked again, but not once it has failed too often. Those of earlier rounds
    # are here only for that.
    failed = [
        attempt for attempt in shown if attempt.outcome in (*_FAILURES, CheckWritingOutcome.ERROR)
    ]
    person = [a for a in failed if a not in asked or a.advisory_id in result.needs_person]
    again = [a for a in failed if a not in person]
    missing = by_outcome[CheckWritingOutcome.FACTS_MISSING]
    waiting = [attempt for attempt in missing if attempt.needs]
    unreadable = [attempt for attempt in missing if not attempt.needs]
    written = [a for a in result.attempts if a.outcome is CheckWritingOutcome.WRITTEN]
    groups = [
        group_of(f"Checks written ({len(written)}), as drafts:", map(_written, written)),
        _HOW if written else "",
        _listed(
            "Checks waiting for facts",
            ", written once an administrator accepts one of the facts proposed (vuln-agent fact)",
            waiting,
            lambda attempt: count_of(len(attempt.needs), "fact proposed", "facts proposed"),
        ),
        _listed("Checks that need facts the agent cannot read yet", "", unreadable),
        _listed(
            "No check would tell more",
            "",
            by_outcome[CheckWritingOutcome.CANNOT_TELL],
        ),
        _listed("Checks not written", ", tried again in the next round", again, _why),
        _listed(
            "Checks a person has to look at",
            ", not tried again until the vulnerability is asked about again",
            person,
            _why,
        ),
    ]
    if result.not_asked:
        why = WHY_LEFT.get(result.stopped)
        groups.append(
            group_of(
                f"Checks still to write ({len(result.not_asked)}){f': {why}' if why else ''}. They"
                " wait for the next round.",
                (f"- {on_one_line(advisory_id)}" for advisory_id in result.not_asked),
            )
        )
    return "\n\n".join(group for group in groups if group)


def _listed(title, after, attempts, note=lambda attempt: "") -> str:
    return group_of(
        f"{title} ({len(attempts)}){after}:",
        (
            f"- {on_one_line(attempt.advisory_id)}"
            + (f": {note(attempt)}" if note(attempt) else "")
            for attempt in attempts
        ),
    )


def _written(attempt: CheckWritingAttempt) -> str:
    assert attempt.check is not None
    name, version = attempt.check
    return f"- {name} version {version}, for {on_one_line(attempt.advisory_id)}"


def _why(attempt: CheckWritingAttempt) -> str:
    if attempt.outcome is CheckWritingOutcome.ERROR:
        return f"error ({on_one_line(attempt.error_type or 'unknown')})"
    return _FAILURES[attempt.outcome]
