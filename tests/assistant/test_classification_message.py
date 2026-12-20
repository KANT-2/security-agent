"""#67: the result message of one classified event. Every value in it comes from code."""

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from agent.advisories import Advisory
from agent.assistant import (
    ClassificationAnswer,
    ClassificationAttempt,
    ClassificationDecision,
    ClassificationRoundResult,
    ClassifiedEvent,
    RoundStop,
    Triage,
    Unclassified,
    classification_message,
)
from agent.scan import AdvisoryEvent, AdvisoryEventKind, AffectedPackage

F = "f" * 64
COLLECTED = datetime(2026, 12, 15, 3, 0, tzinfo=UTC)
REASON = "Only with mod_proxy, see <script>"

NEW = Advisory("CVE-2026-1", "Debian:12", "openssl", summary="Heap overflow")
NEWER = Advisory("CVE-2026-2", "Debian:12", "nginx", summary="Only with the mp4 module")
FAILED = Advisory("CVE-2026-3", "Debian:12", "zlib", summary="Inflate overflow")
STUCK = Advisory("CVE-2026-4", "Debian:12", "curl", summary="Cookie parsing")
KEV = Advisory("CVE-2020-1", "Debian:12", "bash", summary="Command injection")
MAL = Advisory("MAL-2026-1", "npm", "evil", summary="Steals tokens", malicious=True)


def found(advisory, server, version="1.0", location=None):
    return AffectedPackage(
        advisory.id, server, advisory.ecosystem, advisory.package, version, location, COLLECTED
    )


EVENT = AdvisoryEvent(
    AdvisoryEventKind.ADVISORIES_CHANGED,
    (NEW, NEWER, FAILED, STUCK),
    (KEV,),
    (MAL,),
    ("db1", "web1"),
    (
        found(NEW, "db1", "3.0.9-1"),
        found(NEW, "web1", "3.0.11-1~deb12u2"),
        found(NEWER, "web1", "1.22.1-9"),
        found(FAILED, "db1", "1.2.13"),
        found(STUCK, "web1", "7.88.1"),
        found(KEV, "db1", "5.2.15"),
        found(MAL, "web1", "1.0.0", "/srv/app/node_modules/evil"),
    ),
)


def answered(advisory, triage):
    reply = ClassificationAnswer(triage=triage, reason=REASON)
    return ClassificationAttempt.answered(advisory.id, F, reply)


def classified(event=EVENT, earlier=(), **result):
    by_code = tuple(advisory.id for advisory in event.malicious)
    return ClassifiedEvent(event, by_code, earlier, ClassificationRoundResult(**result))


def groups(message):
    """Each group of the message by its first line, with the lines under it."""
    return {title: lines for title, *lines in (part.split("\n") for part in message.split("\n\n"))}


def test_each_answer_lists_its_vulnerabilities_and_servers():
    """#67: each answer with its advisory IDs and the registered names of their servers, with
    the package and installed version, as the #67 design asks."""
    message = classification_message(
        classified(
            earlier=(answered(KEV, Triage.MATCHING_IS_ENOUGH),),
            classified=(
                answered(NEW, Triage.CHECK_NEEDED),
                answered(NEWER, Triage.NO_FURTHER_CHECK),
            ),
        )
    )
    assert groups(message) == {
        "Classification after the vulnerability data was updated: 6 vulnerabilities.": [],
        "Check needed (1):": [
            (
                "- CVE-2026-1: db1 (Debian:12 openssl 3.0.9-1),"
                " web1 (Debian:12 openssl 3.0.11-1~deb12u2)"
            ),
        ],
        "Matching is enough (2):": [
            "- MAL-2026-1, malicious package, answered by code: web1 (npm evil 1.0.0)",
            "- CVE-2020-1: db1 (Debian:12 bash 5.2.15)",
        ],
        "No further check needed (1), the findings stay in the report and the alerts:": [
            "- CVE-2026-2: web1 (Debian:12 nginx 1.22.1-9)",
            "An administrator can change these answers, or have them asked again.",
        ],
    }


def test_no_further_check_unclassified_and_needs_person_are_listed_apart():
    """#67: each in a group of its own, and one vulnerability in one group only."""
    message = classification_message(
        classified(
            classified=(answered(NEWER, Triage.NO_FURTHER_CHECK),),
            unclassified=(Unclassified(ClassificationAttempt.refused(FAILED.id, F, "no"), 1),),
            needs_person=(Unclassified(ClassificationAttempt.invalid(STUCK.id, F, "?"), 3),),
        )
    )
    found = groups(message)
    assert list(found)[1:] == [
        "Matching is enough (1):",
        "No further check needed (1), the findings stay in the report and the alerts:",
        "Unclassified (1), asked again in the next round:",
        (
            "Needs a person (1), not asked again until the question changes"
            " or an administrator asks again:"
        ),
    ]
    assert list(found.values())[2:] == [
        [
            "- CVE-2026-2: web1 (Debian:12 nginx 1.22.1-9)",
            "An administrator can change these answers, or have them asked again.",
        ],
        ["- CVE-2026-3, refusal, 1 failure in a row: db1 (Debian:12 zlib 1.2.13)"],
        ["- CVE-2026-4, invalid reply, 3 failures in a row: web1 (Debian:12 curl 7.88.1)"],
    ]


def test_the_message_has_no_server_address(servers):
    """#67: the message may reach a model in the conversation that follows it (SEC-04). Where a
    package was found is left out too: a path can hold an address."""
    registered = servers.all()
    hidden = replace(found(MAL, "web1", "1.0.0"), location="/mnt/db1.internal/app/node_modules")
    event = replace(EVENT, affected=(*EVENT.affected[:-1], hidden))
    message = classification_message(
        classified(
            event,
            classified=(answered(NEW, Triage.CHECK_NEEDED),),
            unclassified=(Unclassified(ClassificationAttempt.failed(FAILED.id, F, "E"), 0),),
            not_asked=(KEV.id,),
            stopped=RoundStop.LIMIT,
        )
    )
    for server in registered:
        assert f"{server.name} (" in message
        assert server.address not in message
    assert "/mnt/" not in message and "/srv/" not in message


def test_failures_show_their_kind_and_count_only():
    """#66: no refusal reason, no returned text and no error message, which may hold an address
    or a key. Errors are named by their type; one not caused by the request is not counted."""
    message = classification_message(
        classified(
            unclassified=(
                Unclassified(ClassificationAttempt.refused(NEW.id, F, "Refused for 10.0.0.5"), 2),
                Unclassified(ClassificationAttempt.invalid(NEWER.id, F, "<b>maybe</b> fine"), 1),
                Unclassified(ClassificationAttempt.failed(FAILED.id, F, "TimeoutError"), 1),
                Unclassified(
                    ClassificationAttempt.failed(
                        STUCK.id, F, "ModelInvalidRequestError", caused_by_request=True
                    ),
                    1,
                ),
            ),
            needs_person=(
                Unclassified(ClassificationAttempt.refused(KEV.id, F, "cannot help, sk-test"), 3),
            ),
        )
    )
    assert groups(message)["Unclassified (4), asked again in the next round:"] == [
        (
            "- CVE-2026-1, refusal, 2 failures in a row: db1 (Debian:12 openssl 3.0.9-1),"
            " web1 (Debian:12 openssl 3.0.11-1~deb12u2)"
        ),
        "- CVE-2026-2, invalid reply, 1 failure in a row: web1 (Debian:12 nginx 1.22.1-9)",
        (
            "- CVE-2026-3, error (TimeoutError), not counted, 1 failure in a row before it:"
            " db1 (Debian:12 zlib 1.2.13)"
        ),
        (
            "- CVE-2026-4, error (ModelInvalidRequestError), 1 failure in a row:"
            " web1 (Debian:12 curl 7.88.1)"
        ),
    ]
    assert "- CVE-2020-1, refusal, 3 failures in a row: db1 (Debian:12 bash 5.2.15)" in message
    for written in ("10.0.0.5", "<b>", "maybe", "cannot help", "sk-test"):
        assert written not in message


def test_the_models_reason_is_not_in_the_message():
    """#67 question 4 (proposal): the reason is the model's writing. The history keeps it."""
    message = classification_message(
        classified(
            earlier=(answered(KEV, Triage.CHECK_NEEDED),),
            classified=(
                answered(NEW, Triage.MATCHING_IS_ENOUGH),
                answered(NEWER, Triage.NO_FURTHER_CHECK),
            ),
        )
    )
    assert "CVE-2020-1" in message and "CVE-2026-2" in message
    assert "mod_proxy" not in message and "<script>" not in message


def test_malicious_packages_are_marked_as_answered_by_code():
    """12/16 decision on #49: code answers MAL- records; a model's answer carries no mark."""
    message = classification_message(
        classified(classified=(answered(KEV, Triage.MATCHING_IS_ENOUGH),))
    )
    assert groups(message)["Matching is enough (2):"] == [
        "- MAL-2026-1, malicious package, answered by code: web1 (npm evil 1.0.0)",
        "- CVE-2020-1: db1 (Debian:12 bash 5.2.15)",
    ]


def test_answers_code_gave_without_a_model_say_so():
    """2026-12-20: they are answers for now, until a model is set."""
    result = ClassificationRoundResult(stopped=RoundStop.NO_MODEL)
    message = classification_message(
        ClassifiedEvent(EVENT, (MAL.id,), result=result, without_model=(NEW.id, KEV.id))
    )
    assert groups(message)["Matching is enough (3):"] == [
        "- MAL-2026-1, malicious package, answered by code: web1 (npm evil 1.0.0)",
        (
            "- CVE-2026-1, answered by code until a model is set:"
            " db1 (Debian:12 openssl 3.0.9-1), web1 (Debian:12 openssl 3.0.11-1~deb12u2)"
        ),
        "- CVE-2020-1, answered by code until a model is set: db1 (Debian:12 bash 5.2.15)",
    ]
    assert "Not asked" not in message


@pytest.mark.parametrize(
    ("stop", "why"),
    [
        (
            RoundStop.NO_MODEL,
            "no model is set for classification, or it cannot be created, such as without its key",
        ),
        (RoundStop.ERRORS_IN_A_ROW, "the model failed several times in a row"),
        (RoundStop.LIMIT, "the round asked as many as one round may"),
    ],
)
def test_vulnerabilities_left_for_later_say_why(stop, why):
    message = classification_message(classified(not_asked=(NEW.id, KEV.id), stopped=stop))
    assert groups(message)[f"Not asked (2): {why}. They wait for the next round."] == [
        "- CVE-2026-1: db1 (Debian:12 openssl 3.0.9-1), web1 (Debian:12 openssl 3.0.11-1~deb12u2)",
        "- CVE-2020-1: db1 (Debian:12 bash 5.2.15)",
    ]


def test_a_line_break_in_the_data_stays_on_one_line():
    """An ID or a package name from outside cannot start a line of its own (SEC-06)."""
    odd = Advisory("GHSA-1\r\n- CVE-2026-9", "PyPI", "pkg\n\nCheck needed (9):\u2028x\x1b[31m")
    package = AffectedPackage(odd.id, "web1", "PyPI", odd.package, "1.0\t2")
    event = AdvisoryEvent(AdvisoryEventKind.SERVER_CHANGED, (odd,), affected=(package,))
    message = classification_message(
        classified(event, classified=(answered(odd, Triage.CHECK_NEEDED),))
    )
    assert message.split("\n") == [
        "Classification after a server was registered or collected again: 1 vulnerability.",
        "",
        "Check needed (1):",
        "- GHSA-1  - CVE-2026-9: web1 (PyPI pkg  Check needed (9): x [31m 1.0 2)",
    ]


@pytest.mark.parametrize("hidden", ["\u202e", "\u2066", "\u200b", "\ufeff"])
def test_characters_that_do_not_print_become_spaces(hidden):
    """A bidi override, a zero-width space or a byte order mark in outside data cannot make an
    ID or a version read as another (SEC-06)."""
    odd = Advisory(f"CVE-2026-1{hidden}", "Debian:12", "openssl")
    package = AffectedPackage(odd.id, "web1", "Debian:12", "openssl", f"3.0{hidden})1bew")
    event = AdvisoryEvent(AdvisoryEventKind.SERVER_CHANGED, (odd,), affected=(package,))
    message = classification_message(
        classified(event, classified=(answered(odd, Triage.CHECK_NEEDED),))
    )
    assert message.split("\n")[-1] == "- CVE-2026-1 : web1 (Debian:12 openssl 3.0 )1bew)"


def test_markdown_and_html_in_the_data_stay_as_they_are():
    """The message is plain text: it is not escaped, so it has to be shown as it is (SEC-06)."""
    odd = Advisory("GHSA-<b>1</b>", "npm", "[docs](https://e.example)")
    package = AffectedPackage(odd.id, "web1", "npm", odd.package, "**1.0**")
    event = AdvisoryEvent(AdvisoryEventKind.SERVER_CHANGED, (odd,), affected=(package,))
    message = classification_message(
        classified(event, classified=(answered(odd, Triage.NO_FURTHER_CHECK),))
    )
    assert message.split("\n")[-2] == (
        "- GHSA-<b>1</b>: web1 (npm [docs](https://e.example) **1.0**)"
    )


def test_an_id_cleaned_for_storing_finds_its_servers():
    """The history gives the ID with NUL replaced; the event has it as the data had it."""
    odd = Advisory("GHSA-\x00x", "PyPI", "pkg")
    package = AffectedPackage(odd.id, "web1", "PyPI", "pkg", "1.0")
    event = AdvisoryEvent(AdvisoryEventKind.SERVER_CHANGED, (odd,), affected=(package,))
    message = classification_message(
        classified(event, classified=(answered(odd, Triage.CHECK_NEEDED),))
    )
    assert message.split("\n")[-1] == "- GHSA-\ufffdx: web1 (PyPI pkg 1.0)"
    assert "\x00" not in message


def test_groups_with_nothing_are_left_out():
    message = classification_message(classified(classified=(answered(NEW, Triage.CHECK_NEEDED),)))
    assert list(groups(message)) == [
        "Classification after the vulnerability data was updated: 6 vulnerabilities.",
        "Check needed (1):",
        "Matching is enough (1):",
    ]
    empty = AdvisoryEvent(AdvisoryEventKind.SCHEDULED_COLLECTION)
    assert classification_message(classified(empty)) == (
        "Classification after the scheduled collection: 0 vulnerabilities."
    )


def test_the_message_is_the_same_for_the_same_result():
    def made():
        return classified(
            classified=(answered(NEW, Triage.CHECK_NEEDED),),
            unclassified=(Unclassified(ClassificationAttempt.refused(FAILED.id, F, "no"), 1),),
            not_asked=(KEV.id,),
            stopped=RoundStop.LIMIT,
        )

    assert classification_message(made()) == classification_message(made())


def test_the_message_says_who_decided():
    """#65: an answer an administrator set says so, by login, among the others of its group:
    code first, then administrators, then earlier answers, then this round (proposal). The note
    is not a field of a decision, so it cannot be in the message (#67 design)."""
    decisions = (
        ClassificationDecision(NEWER.id, Triage.CHECK_NEEDED, 1, "admin", COLLECTED),
        ClassificationDecision(FAILED.id, Triage.MATCHING_IS_ENOUGH, 2, "ops.lead", COLLECTED),
    )
    message = classification_message(
        ClassifiedEvent(
            EVENT,
            (MAL.id,),
            (answered(KEV, Triage.CHECK_NEEDED),),
            ClassificationRoundResult(classified=(answered(NEW, Triage.CHECK_NEEDED),)),
            decisions,
        )
    )
    found = groups(message)
    assert found["Check needed (3):"] == [
        "- CVE-2026-2 (decided by admin): web1 (Debian:12 nginx 1.22.1-9)",
        "- CVE-2020-1: db1 (Debian:12 bash 5.2.15)",
        (
            "- CVE-2026-1: db1 (Debian:12 openssl 3.0.9-1),"
            " web1 (Debian:12 openssl 3.0.11-1~deb12u2)"
        ),
    ]
    assert found["Matching is enough (2):"] == [
        "- MAL-2026-1, malicious package, answered by code: web1 (npm evil 1.0.0)",
        "- CVE-2026-3 (decided by ops.lead): db1 (Debian:12 zlib 1.2.13)",
    ]


def test_no_further_check_says_an_administrator_can_change_it():
    """12/18 decision 13: the group ends with a line that an administrator can change these
    answers, now that the administrators' API can (2026-12-20). No route is named (proposal)."""
    message = classification_message(
        classified(classified=(answered(NEWER, Triage.NO_FURTHER_CHECK),))
    )
    title = "No further check needed (1), the findings stay in the report and the alerts:"
    assert (
        groups(message)[title][-1]
        == "An administrator can change these answers, or have them asked again."
    )
    other = classification_message(classified(classified=(answered(NEW, Triage.CHECK_NEEDED),)))
    assert "An administrator can change these answers, or have them asked again." not in other, (
        "only under that answer"
    )


def test_an_answer_on_data_that_changed_since_says_so():
    """classification-admin-api.md: the data the administrator decided on has changed, so they
    may want it asked again. It is not asked again by itself (#65)."""
    decisions = (
        ClassificationDecision(NEWER.id, Triage.CHECK_NEEDED, 1, "admin", COLLECTED, "a" * 64),
        ClassificationDecision(FAILED.id, Triage.CHECK_NEEDED, 1, "admin", COLLECTED),
    )
    message = classification_message(
        ClassifiedEvent(
            EVENT, (), (), ClassificationRoundResult(), decisions, data_changed=(NEWER.id,)
        )
    )
    assert groups(message)["Check needed (2):"] == [
        (
            "- CVE-2026-2 (decided by admin), the vulnerability data changed since:"
            " web1 (Debian:12 nginx 1.22.1-9)"
        ),
        "- CVE-2026-3 (decided by admin): db1 (Debian:12 zlib 1.2.13)",
    ]
