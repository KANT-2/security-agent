from collections.abc import Sequence

from agent.assistant.attempt_history import AttemptHistory
from agent.assistant.attempt_kind import AttemptKind
from agent.assistant.classification_answer import ClassificationAnswer
from agent.assistant.classification_attempt import ClassificationAttempt
from agent.assistant.triage import Triage
from agent.storage import Database

_COLUMNS = (
    "advisory_id, fingerprint, kind, triage, reason, returned_text, refusal_reason, error_type,"
    " caused_by_request"
)


class ClassificationStore(AttemptHistory):
    """The classification history in the database (#65): every attempt, only added.

    The app can neither change nor delete an attempt. An administrator's request to ask a
    vulnerability again is kept too, and hides the attempts before it (12/16 decision on #90).
    The servers are not kept here: the vulnerability is the same on each (SEC-04).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def attempts(self, advisory_id: str, fingerprint: str) -> Sequence[ClassificationAttempt]:
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS} FROM classification_attempts"
                " WHERE advisory_id = %s AND fingerprint = %s AND at > coalesce("
                " (SELECT max(at) FROM classification_reasks WHERE advisory_id = %s),"
                " '-infinity') ORDER BY at, id",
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

    def ask_again(self, advisory_id: str, actor_id: int | None = None) -> None:
        """Have a vulnerability asked again, such as one that needs a person (#66).

        The earlier attempts stay in the table but no longer count. Which screen or command
        calls this is not decided yet (#90, item 4).
        """
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO classification_reasks (advisory_id, actor_id) VALUES (%s, %s)",
                (advisory_id, actor_id),
            )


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
