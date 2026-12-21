from collections.abc import Iterable

from agent.assistant.attempt_kind import AttemptKind
from agent.assistant.classified_event import ClassifiedEvent
from agent.assistant.round_stop import RoundStop
from agent.assistant.triage import Triage
from agent.assistant.unclassified import Unclassified
from agent.scan import AdvisoryEvent, AdvisoryEventKind
from agent.storage import storable_text

_WHY = {
    AdvisoryEventKind.ADVISORIES_CHANGED: "the vulnerability data was updated",
    AdvisoryEventKind.SCHEDULED_COLLECTION: "the scheduled collection",
    AdvisoryEventKind.SERVER_CHANGED: "a server was registered or collected again",
}

# Each answer's title, and what follows its count.
_ANSWERS = (
    (Triage.CHECK_NEEDED, "Check needed", ""),
    (Triage.MATCHING_IS_ENOUGH, "Matching is enough", ""),
    (
        Triage.NO_FURTHER_CHECK,
        "No further check needed",
        ", the findings stay in the report and the alerts",
    ),
)

# MAL- records: code answers them, never a model (12/16 decision on #49).
_CODE = "malicious package, answered by code"

# Without a model code answers "matching is enough", and a model is asked once set (2026-12-20).
_WITHOUT_MODEL = "answered by code until a model is set"

# Under "no further check needed": an administrator can change an answer (12/18 decision 13),
# now that the administrators' API can (2026-12-20). No route or screen is named (proposal).
_CHANGEABLE = "An administrator can change these answers, or have them asked again."

# After an administrator's answer whose record changed since it was set (2026-12-20).
_DATA_CHANGED = "the vulnerability data changed since"

_FAILURES = {
    AttemptKind.INVALID: "invalid reply",
    AttemptKind.REFUSAL: "refusal",
}

# Why a round left vulnerabilities for the next one.
WHY_LEFT = {
    RoundStop.NO_MODEL: (
        "no model is set for classification, or it cannot be created, such as without its key"
    ),
    RoundStop.ERRORS_IN_A_ROW: "the model failed several times in a row",
    RoundStop.LIMIT: "the round asked as many as one round may",
    RoundStop.STOPPED: "a hook stopped the model call, such as a token limit",
}


def classification_message(classified: ClassifiedEvent, *, only_new: bool = False) -> str:
    """The result of classifying one event, for the administrator (#67, AGT-05).

    With `only_new` it lists only what this round asked, as a run that repeats every day would
    otherwise tell every earlier answer again (2026-12-21).

    Everything in it comes from code: the kind of the event, the advisory IDs of each answer
    with the registered names of the servers they were found on, the packages and installed
    versions, the login of the administrator who set an answer (proposal), and for a failure
    only its kind and how many there were in a row. No text a model wrote is in it, neither the
    reason nor an invalid reply nor a refusal's reason (proposal, #67 question 4): the
    classification history keeps those. Nor is an administrator's note, which may name a server
    or an address (#67 design). Nor is an address, or where a package was found, which can hold
    one: the message may reach a model in a conversation that follows it (WEB-02, SEC-04).

    It is plain text, to be shown exactly as it is: IDs and package names come from outside
    (SEC-06), and Markdown or HTML in them is not escaped. Characters that do not print in them,
    such as line breaks, control characters, bidi overrides and zero-width spaces, become
    spaces, so each vulnerability stays on one line and reads as it is stored. A group with
    nothing in it is left out. It goes to the main conversation of every user who receives
    results (WEB-02).
    """
    event = classified.event
    count = len({storable_text(a.id) for a in (*event.new, *event.kev, *event.malicious)})
    why = _WHY.get(event.kind, on_one_line(str(event.kind)))
    found = count_of(count, "vulnerability", "vulnerabilities")
    groups = [f"Classification after {why}: {found}."]
    if only_new:
        groups = [f"Classification after {why}: asked about {classified.result.asked} of {found}."]
        if unasked := len(classified.without_model):
            groups.append(
                f"Not asked ({unasked}): {WHY_LEFT[RoundStop.NO_MODEL]}. Code answers"
                ' "matching is enough" for them until then.'
            )
        classified = classified.of_this_round()
    by_code = {storable_text(advisory_id) for advisory_id in classified.by_code}
    for_now = {storable_text(advisory_id) for advisory_id in classified.without_model}
    by_admin = {storable_text(decision.advisory_id): decision for decision in classified.decided}
    changed = {storable_text(advisory_id) for advisory_id in classified.data_changed}
    for triage, title, after in _ANSWERS:
        items = []
        for advisory_id in classified.answered(triage):
            cleaned = storable_text(advisory_id)
            decision = by_admin.get(cleaned)
            if decision is not None and decision.triage is triage:
                note = _DATA_CHANGED if cleaned in changed else ""
                items.append(_item(event, advisory_id, note, by=decision.actor))
            elif cleaned in by_code:
                items.append(_item(event, advisory_id, _CODE))
            else:
                items.append(
                    _item(event, advisory_id, _WITHOUT_MODEL if cleaned in for_now else "")
                )
        group = group_of(f"{title} ({len(items)}){after}:", items)
        if triage is Triage.NO_FURTHER_CHECK and group:
            group += f"\n{_CHANGEABLE}"
        groups.append(group)
    result = classified.result
    groups.append(
        group_of(
            f"Unclassified ({len(result.unclassified)}), asked again in the next round:",
            [_failed(event, failed) for failed in result.unclassified],
        )
    )
    groups.append(
        group_of(
            f"Needs a person ({len(result.needs_person)}), not asked again until the question"
            " changes or an administrator asks again:",
            [_failed(event, failed) for failed in result.needs_person],
        )
    )
    left = WHY_LEFT.get(result.stopped)
    reason = f": {left}." if left else "."
    groups.append(
        group_of(
            f"Not asked ({len(result.not_asked)}){reason} They wait for the next round.",
            [_item(event, advisory_id) for advisory_id in result.not_asked],
        )
    )
    return "\n\n".join(group for group in groups if group)


def group_of(title: str, items: Iterable[str]) -> str:
    """The title and its lines, or "" if there are none."""
    lines = list(items)
    return "\n".join((title, *lines)) if lines else ""


def _item(event: AdvisoryEvent, advisory_id: str, note: str = "", *, by: str = "") -> str:
    """One vulnerability on one line: its ID, who decided it, a note, then where it was found."""
    text = f"- {on_one_line(advisory_id)}"
    if by:
        text += f" (decided by {on_one_line(by)})"
    if note:
        text += f", {note}"
    # The location is left out: a path can hold an address (SEC-04).
    places = dict.fromkeys(
        f"{on_one_line(package.server)} ({on_one_line(package.ecosystem)} {on_one_line(package.package)}"
        f" {on_one_line(package.version)})"
        for package in event.affected_by(advisory_id)
    )
    return f"{text}: {', '.join(places)}" if places else text


def _failed(event: AdvisoryEvent, failed: Unclassified) -> str:
    """The kind of the last failure and how many in a row. An error is named by its type only."""
    attempt = failed.attempt
    if attempt.kind == AttemptKind.ERROR:
        kind = f"error ({on_one_line(attempt.error_type or 'unknown')})"
    else:
        kind = _FAILURES.get(attempt.kind, on_one_line(str(attempt.kind)))
    in_a_row = count_of(failed.failures_in_a_row, "failure", "failures") + " in a row"
    if not attempt.is_failure:
        # Such as a timeout: not the vulnerability's fault, so the count is the one before it.
        in_a_row = f"not counted, {in_a_row} before it"
    return _item(event, attempt.advisory_id, f"{kind}, {in_a_row}")


def count_of(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


def on_one_line(text: str) -> str:
    """Outside text on one line, with what could not be sent or saved replaced (#65).

    Every character that does not print becomes a space, as the collectors clean what a server
    writes: line breaks and control characters could start a line of their own, and format
    characters, such as a bidi override, could make a version or a server read as another.
    """
    return "".join(
        character if character.isprintable() else " " for character in storable_text(text)
    )
