import re
from collections.abc import Sequence
from datetime import datetime

import psycopg

from agent.assistant.attempt_history import AttemptHistory
from agent.assistant.attempt_kind import AttemptKind
from agent.assistant.classification_answer import ClassificationAnswer
from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.classification_decision import ClassificationDecision
from agent.assistant.triage import Triage
from agent.storage import Database, storable_text
from agent.users import Role, UserStatus

_COLUMNS = (
    "advisory_id, fingerprint, kind, triage, reason, returned_text, refusal_reason, error_type,"
    " caused_by_request"
)
# A SHA-256 as hex, as the tables keep fingerprints.
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
# When the vulnerability was last asked again. Only what is after it counts (12/16 decision).
_ASKED_AGAIN = (
    "coalesce((SELECT max(r.at) FROM classification_reasks r WHERE r.advisory_id = %s),"
    " '-infinity')"
)


class ClassificationStore(AttemptHistory):
    """The classification history in the database (#65): every attempt, only added.

    The app can neither change nor delete an attempt. An administrator's request to ask a
    vulnerability again is kept too, and hides the attempts before it (12/16 decision on #90).
    So are the answers administrators set (#65), which the same request withdraws (proposal).
    The servers are not kept here: the vulnerability is the same on each (SEC-04).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def attempts(self, advisory_id: str, fingerprint: str) -> Sequence[ClassificationAttempt]:
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS} FROM classification_attempts"
                f" WHERE advisory_id = %s AND fingerprint = %s AND at > {_ASKED_AGAIN}"
                " ORDER BY at, id",
                (advisory_id, fingerprint, advisory_id),
            ).fetchall()
        return [_attempt(row) for row in rows]

    def add(self, attempt: ClassificationAttempt) -> None:
        answer = attempt.answer
        with self.database.transaction() as connection:
            connection.execute(
                f"INSERT INTO classification_attempts ({_COLUMNS})"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    attempt.advisory_id,
                    attempt.fingerprint,
                    AttemptKind(attempt.kind),
                    Triage(answer.triage) if answer is not None else None,
                    answer.reason if answer is not None else None,
                    attempt.returned_text,
                    attempt.refusal_reason,
                    attempt.error_type,
                    attempt.caused_by_request,
                ),
            )

    def ask_again(self, advisory_id: str, actor: int) -> None:
        """Have a vulnerability asked again, such as one that needs a person (#66).

        The earlier attempts stay in the table but no longer count, and neither does an answer
        an administrator set before it (12/18 decision 14). The ID is kept with NUL and lone
        surrogates replaced, as `decide` keeps it, so the same ID that set an answer withdraws
        it. Like `decide`, only an approved administrator may: raises PermissionError otherwise
        (12/18 decision 15, 2026-12-20).
        """
        advisory_id = storable_text(advisory_id)
        with self.database.transaction() as connection:
            _approved_admin(connection, actor)
            connection.execute(
                "INSERT INTO classification_reasks (advisory_id, actor_id) VALUES (%s, %s)",
                (advisory_id, actor),
            )

    def decide(
        self,
        advisory_id: str,
        triage: Triage,
        *,
        actor: int,
        note: str | None = None,
        data_fingerprint: str | None = None,
    ) -> ClassificationDecision:
        """Set the answer for a vulnerability, as an approved administrator (#65, #64).

        It stands over the model's answers, whatever the fingerprint, until the vulnerability is
        asked again. A later decision stands over an earlier one; both stay in the table. A
        MAL- record is refused: code answers those, never an administrator (AGT-05, 12/18
        decision 16, 2026-12-20). Raises PermissionError unless `actor` is an approved
        administrator, and ValueError for another answer, a MAL- record, an advisory ID or a
        note with nothing that prints but spaces, or a data fingerprint that is not a SHA-256.
        The ID and the note are kept with NUL and lone surrogates replaced, as attempts are. The
        note is kept for the record only: it is never read back, so it cannot reach the result
        message, check writing or a model (#67). `data_fingerprint` is the record's data as it
        was decided on, if it was found (ClassificationRequest.data_fingerprint).
        """
        answer = Triage(triage)
        if not _has_words(advisory_id) or (note is not None and not _has_words(note)):
            raise ValueError("A decision needs an advisory ID, and a note with words if it has one")
        advisory_id = storable_text(advisory_id)
        if is_malicious(advisory_id):
            raise ValueError("Code answers malicious package records: they take no decision")
        if data_fingerprint is not None and not _FINGERPRINT.fullmatch(data_fingerprint):
            raise ValueError("The data fingerprint must be a SHA-256 in hex")
        note = None if note is None else storable_text(note)
        with self.database.transaction() as connection:
            login = _approved_admin(connection, actor)
            (at,) = connection.execute(
                "INSERT INTO classification_decisions"
                " (advisory_id, triage, note, actor_id, data_fingerprint)"
                " VALUES (%s, %s, %s, %s, %s) RETURNING at",
                (advisory_id, answer, note, actor, data_fingerprint),
            ).fetchone()
        return ClassificationDecision(advisory_id, answer, actor, login, at, data_fingerprint)

    def decision(self, advisory_id: str) -> ClassificationDecision | None:
        advisory_id = storable_text(advisory_id)
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT d.advisory_id, d.triage, d.actor_id, u.login, d.at, d.data_fingerprint"
                " FROM classification_decisions d JOIN users u ON u.id = d.actor_id"
                f" WHERE d.advisory_id = %s AND d.at > {_ASKED_AGAIN}"
                " ORDER BY d.at DESC, d.id DESC LIMIT 1",
                (advisory_id, advisory_id),
            ).fetchone()
        return None if row is None else ClassificationDecision(*row)

    def decided(self) -> list[ClassificationDecision]:
        """The answers administrators set that stand now, one for each vulnerability, by ID.

        Each is the latest since its vulnerability was last asked again. The administrators'
        list shows them with the latest event's vulnerabilities (classification-admin-api.md).
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT DISTINCT ON (d.advisory_id)"
                " d.advisory_id, d.triage, d.actor_id, u.login, d.at, d.data_fingerprint"
                " FROM classification_decisions d JOIN users u ON u.id = d.actor_id"
                " WHERE d.at > coalesce((SELECT max(r.at) FROM classification_reasks r"
                " WHERE r.advisory_id = d.advisory_id), '-infinity')"
                " ORDER BY d.advisory_id, d.at DESC, d.id DESC"
            ).fetchall()
        return [ClassificationDecision(*row) for row in rows]

    def since_asked_again(self, advisory_id: str) -> list[tuple[datetime, ClassificationAttempt]]:
        """Every attempt for this vulnerability since it was last asked again, with its time.

        Of any fingerprint, oldest first. The administrators' page reads the model's text in them
        as text from outside (SEC-06); no tool of the model reads them (AGT-04).
        """
        advisory_id = storable_text(advisory_id)
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT at, {_COLUMNS} FROM classification_attempts"
                f" WHERE advisory_id = %s AND at > {_ASKED_AGAIN} ORDER BY at, id",
                (advisory_id, advisory_id),
            ).fetchall()
        return [(row[0], _attempt(row[1:])) for row in rows]


def is_malicious(advisory_id: str) -> bool:
    """Whether the ID is of a malicious package record, as OsvClient tells them (VUL-05)."""
    return advisory_id.startswith("MAL-")


def _approved_admin(connection: psycopg.Connection, actor: int) -> str:
    """The login of `actor`, locked FOR SHARE so they cannot be disabled or demoted until the
    transaction ends. Raises PermissionError unless they are an approved administrator.
    """
    row = connection.execute(
        "SELECT login FROM users WHERE id = %s AND role = %s AND status = %s FOR SHARE",
        (actor, Role.ADMIN, UserStatus.APPROVED),
    ).fetchone()
    if row is None:
        raise PermissionError("Only an approved administrator can decide a classification")
    return row[0]


def _has_words(text: str) -> bool:
    """Whether the text has a character that prints and is not a space.

    NUL, a lone surrogate or a zero-width space alone would be kept as if it were a word.
    """
    return any(char.isprintable() and not char.isspace() for char in text)


def _attempt(row: tuple) -> ClassificationAttempt:
    advisory_id, fingerprint, kind, triage, reason, returned, refusal, error, by_request = row
    answer = None if triage is None else ClassificationAnswer(triage=triage, reason=reason)
    return ClassificationAttempt(
        advisory_id,
        fingerprint,
        AttemptKind(kind),
        answer,
        returned,
        refusal,
        error,
        by_request,
    )
