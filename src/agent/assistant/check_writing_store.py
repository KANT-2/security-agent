from collections.abc import Sequence

from agent.assistant.check_writing_attempt import CheckWritingAttempt
from agent.assistant.check_writing_outcome import CheckWritingOutcome
from agent.storage import Database, storable_text

_COLUMNS = (
    "advisory_id, fingerprint, outcome, check_name, check_version, needs, reason, error_type,"
    " caused_by_request"
)
# The most of the model's reason that is kept.
LONGEST_REASON = 2_000


class CheckWritingStore:
    """Every run that was to write a check for a vulnerability, only added (AGT-05)."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def attempts(self, advisory_id: str, fingerprint: str) -> Sequence[CheckWritingAttempt]:
        """The runs for this vulnerability and question, oldest first.

        Only those since an administrator last had the vulnerability asked again, as for its
        classification (ClassificationStore.ask_again).
        """
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS} FROM check_writings"
                " WHERE advisory_id = %s AND fingerprint = %s AND at > coalesce("
                "(SELECT max(r.at) FROM classification_reasks r WHERE r.advisory_id = %s),"
                " '-infinity') ORDER BY at, id",
                (advisory_id, fingerprint, advisory_id),
            ).fetchall()
        return [_attempt(row) for row in rows]

    def was_written(self, advisory_id: str) -> bool:
        """Whether a check was ever written for this vulnerability, whatever the question was."""
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT EXISTS (SELECT FROM check_writings"
                " WHERE advisory_id = %s AND outcome = 'written')",
                (advisory_id,),
            ).fetchone()
        return bool(row and row[0])

    def add(self, attempt: CheckWritingAttempt) -> None:
        name, version = attempt.check or (None, None)
        with self.database.transaction() as connection:
            connection.execute(
                f"INSERT INTO check_writings ({_COLUMNS})"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    attempt.advisory_id,
                    attempt.fingerprint,
                    attempt.outcome,
                    name,
                    version,
                    list(attempt.needs),
                    storable_text(attempt.reason)[:LONGEST_REASON],
                    attempt.error_type,
                    attempt.caused_by_request,
                ),
            )


def _attempt(row: tuple) -> CheckWritingAttempt:
    advisory_id, fingerprint, outcome, name, version, needs, reason, error_type, by_request = row
    return CheckWritingAttempt(
        advisory_id,
        fingerprint,
        CheckWritingOutcome(outcome),
        (name, version) if name is not None else None,
        tuple(needs),
        reason,
        error_type,
        by_request,
    )
