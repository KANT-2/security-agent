import psycopg

from agent.assistant.model_call_outcome import ModelCallOutcome
from agent.assistant.model_call_record import ModelCallRecord
from agent.models import ModelTask, ReasoningEffort
from agent.storage import Database

_COLUMNS = (
    "at, task, provider, model, input_tokens, output_tokens, duration_ms, outcome, effort,"
    " conversation_id, message_id, message_at, langsmith_run_id"
)


class ModelCallLog:
    """The usage of every model call: no prompt, answer or error message (#69, #45).

    Only added, split by month; the app cannot change or delete a call. The bodies are in the
    messages, redacted, and LangSmith sees the flow without them (SEC-05).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def add(self, call: ModelCallRecord) -> None:
        """Store a call. With a message, its conversation is the message's.

        Raises ValueError for a wrong value or a message of another conversation, and
        LookupError for an unknown conversation or message.
        """
        task, outcome = ModelTask(call.task), ModelCallOutcome(call.outcome)
        effort = ReasoningEffort(call.effort) if call.effort is not None else None
        try:
            with self.database.transaction() as connection:
                conversation = self._conversation(connection, call)
                connection.execute(
                    f"INSERT INTO model_calls ({_COLUMNS})"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        call.at,
                        task,
                        call.provider,
                        call.model,
                        call.input_tokens,
                        call.output_tokens,
                        call.duration_ms,
                        outcome,
                        effort,
                        conversation,
                        call.message_id,
                        call.message_at,
                        call.langsmith_run_id,
                    ),
                )
        except psycopg.errors.CheckViolation as error:
            if error.diag.constraint_name is None:
                raise  # No partition holds that time; it is not a wrong value.
            raise ValueError(
                "Invalid model call: a negative count, or a message without its time"
            ) from None
        except psycopg.errors.ForeignKeyViolation:
            raise LookupError("No such conversation or message") from None

    @staticmethod
    def _conversation(connection: psycopg.Connection, call: ModelCallRecord) -> int | None:
        """The conversation of the call's message, so the two never disagree."""
        if call.message_id is None or call.message_at is None:
            return call.conversation_id
        row = connection.execute(
            "SELECT conversation_id FROM messages WHERE id = %s AND created_at = %s",
            (call.message_id, call.message_at),
        ).fetchone()
        if row is None:
            raise LookupError("No such message")
        if call.conversation_id not in (None, row[0]):
            raise ValueError("The message belongs to another conversation")
        return row[0]

    def of_conversation(self, conversation_id: int) -> list[ModelCallRecord]:
        """The calls of a conversation in the order they were made."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS} FROM model_calls WHERE conversation_id = %s ORDER BY at, id",
                (conversation_id,),
            ).fetchall()
        return [_call(row) for row in rows]


def _call(row: tuple) -> ModelCallRecord:
    at, task, provider, model, input_tokens, output_tokens, duration_ms, outcome, effort, *rest = (
        row
    )
    return ModelCallRecord(
        at,
        ModelTask(task),
        provider,
        model,
        input_tokens,
        output_tokens,
        duration_ms,
        ModelCallOutcome(outcome),
        ReasoningEffort(effort) if effort is not None else None,
        *rest,
    )
