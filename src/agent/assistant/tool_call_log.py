import psycopg
from psycopg.types.json import Jsonb

from agent.assistant.redacted_value import redacted_value
from agent.assistant.redactor import Redactor
from agent.assistant.tool_call_record import ToolCallRecord
from agent.assistant.tool_call_status import ToolCallStatus
from agent.storage import Database

_COLUMNS = (
    "message_id, message_at, tool, arguments, result, status, started_at, ended_at, error_kind"
)


class ToolCallLog:
    """Every tool call with its arguments and result, redacted (#69, SEC-04).

    Only added, split by month; the app cannot change or delete a call. A tool result is the text
    the model saw: verdicts, never file contents (CHK-06).
    """

    def __init__(self, database: Database, redactor: Redactor) -> None:
        self.database = database
        self.redactor = redactor

    def add(self, call: ToolCallRecord) -> None:
        """Store a call under the message that asked for it, in that message's conversation."""
        # Redacting reads the servers with a connection of its own: it is done before one is held.
        arguments = Jsonb(redacted_value(self.redactor, call.arguments))
        result = redacted_value(self.redactor, call.result)
        try:
            with self.database.transaction() as connection:
                row = connection.execute(
                    f"INSERT INTO tool_calls ({_COLUMNS}, conversation_id, user_id)"
                    " SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s, conversation_id, user_id"
                    " FROM messages WHERE id = %s AND created_at = %s RETURNING id",
                    (
                        call.message_id,
                        call.message_at,
                        call.tool,
                        arguments,
                        result,
                        call.status,
                        call.started_at,
                        call.ended_at,
                        call.error_kind,
                        call.message_id,
                        call.message_at,
                    ),
                ).fetchone()
        except psycopg.errors.CheckViolation as error:
            if error.diag.constraint_name is None:
                raise  # No partition holds that time; it is not a wrong value.
            raise ValueError("A tool call cannot have that status") from None
        if row is None:
            raise LookupError("No such message")

    def of_conversation(self, conversation_id: int) -> list[ToolCallRecord]:
        """The calls of a conversation in the order they started."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS} FROM tool_calls WHERE conversation_id = %s"
                " ORDER BY started_at, id",
                (conversation_id,),
            ).fetchall()
        return [_call(row) for row in rows]


def _call(row: tuple) -> ToolCallRecord:
    *start, status, started_at, ended_at, error_kind = row
    return ToolCallRecord(*start, ToolCallStatus(status), started_at, ended_at, error_kind)
