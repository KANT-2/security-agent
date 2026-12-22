import psycopg

from agent.assistant.logged_conversation import LoggedConversation
from agent.assistant.logged_message import LoggedMessage
from agent.assistant.message_role import MessageRole
from agent.assistant.redacted_value import redacted_value
from agent.assistant.redactor import Redactor
from agent.storage import Database

_CONVERSATION = (
    "id, user_id, title, thread_id, created_at, archived_at, main, delivered_result_id, work_server"
)
_MESSAGE = "id, created_at, conversation_id, role, content, provider, model"

# The stored title of a main conversation. The screen shows a name of its own for it.
MAIN_TITLE = "Main conversation"


class ConversationStore:
    """The users' conversations and their messages, for the screen and audits (#69).

    Titles and bodies are redacted before they are stored: an address the user typed is kept as
    the name of its server (SEC-04). Messages are only added, split by month; the app cannot
    change or delete them. Who may read them and for how long is undecided (#38), so nothing
    here deletes. The state the agent continues from stays in the checkpointer (#46).
    """

    def __init__(self, database: Database, redactor: Redactor) -> None:
        self.database = database
        self.redactor = redactor

    def start(
        self, user_id: int, thread_id: str, title: str, *, work_server: str | None = None
    ) -> LoggedConversation:
        """Store a new conversation of a user. A thread belongs to one conversation.

        With `work_server` it is a remediation conversation for that server, which nothing can
        change afterwards (REM-01).
        """
        # Redacting reads the servers with a connection of its own: it is done before one is held.
        title = redacted_value(self.redactor, title)
        try:
            with self.database.transaction() as connection:
                row = connection.execute(
                    "INSERT INTO conversations (user_id, title, thread_id, work_server)"
                    " VALUES (%s, %s, %s, %s)"
                    f" RETURNING {_CONVERSATION}",
                    (user_id, title, thread_id, work_server),
                ).fetchone()
        except psycopg.errors.UniqueViolation:
            raise ValueError("Another conversation already uses that thread") from None
        except psycopg.errors.ForeignKeyViolation:
            raise LookupError("No such user") from None
        return LoggedConversation(*row)

    def main(self, user_id: int, thread_id: str) -> LoggedConversation:
        """The user's main conversation (WEB-02), started with `thread_id` if there is none yet.

        A user has one: two calls at once both get the one that was stored first.
        """
        try:
            with self.database.transaction() as connection:
                connection.execute(
                    "INSERT INTO conversations (user_id, title, thread_id, main)"
                    " VALUES (%s, %s, %s, true)"
                    " ON CONFLICT (user_id) WHERE main DO NOTHING",
                    (user_id, MAIN_TITLE, thread_id),
                )
                row = connection.execute(
                    f"SELECT {_CONVERSATION} FROM conversations WHERE user_id = %s AND main",
                    (user_id,),
                ).fetchone()
        except psycopg.errors.ForeignKeyViolation:
            raise LookupError("No such user") from None
        return LoggedConversation(*row)

    def main_threads(self) -> set[str]:
        """The threads of every user's main conversation."""
        with self.database.transaction() as connection:
            rows = connection.execute("SELECT thread_id FROM conversations WHERE main").fetchall()
        return {thread for (thread,) in rows}

    def work_servers(self) -> dict[str, str]:
        """The server of every remediation conversation, by thread (REM-01)."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT thread_id, work_server FROM conversations WHERE work_server IS NOT NULL"
            ).fetchall()
        return dict(rows)

    def results(self, conversation_id: int) -> list[LoggedMessage]:
        """The results posted in a conversation (WEB-02), oldest first."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_MESSAGE} FROM messages WHERE conversation_id = %s AND role = %s"
                " ORDER BY id",
                (conversation_id, MessageRole.RESULT),
            ).fetchall()
        return [_message(row) for row in rows]

    def latest_result(self, conversation_id: int) -> int | None:
        """The id of the latest result posted in a conversation, or None if there is none."""
        with self.database.transaction() as connection:
            (latest,) = connection.execute(
                "SELECT max(id) FROM messages WHERE conversation_id = %s AND role = %s",
                (conversation_id, MessageRole.RESULT),
            ).fetchone()
        return latest

    def delivered(self, conversation_id: int, result_id: int) -> None:
        """Note that the results up to `result_id` were given to the model. It never goes back."""
        self._update(
            "UPDATE conversations"
            " SET delivered_result_id = greatest(delivered_result_id, %s) WHERE id = %s",
            (result_id, conversation_id),
        )

    def get(self, thread_id: str) -> LoggedConversation | None:
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {_CONVERSATION} FROM conversations WHERE thread_id = %s", (thread_id,)
            ).fetchone()
        return LoggedConversation(*row) if row else None

    def of_user(self, user_id: int) -> list[LoggedConversation]:
        """A user's conversations, newest first, archived ones included."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_CONVERSATION} FROM conversations WHERE user_id = %s"
                " ORDER BY created_at DESC, id DESC",
                (user_id,),
            ).fetchall()
        return [LoggedConversation(*row) for row in rows]

    def rename(self, conversation_id: int, title: str) -> None:
        title = redacted_value(self.redactor, title)
        self._update("UPDATE conversations SET title = %s WHERE id = %s", (title, conversation_id))

    def archive(self, conversation_id: int) -> None:
        """Hide a conversation from its user's list. Its messages are kept."""
        self._update(
            "UPDATE conversations SET archived_at = coalesce(archived_at, clock_timestamp())"
            " WHERE id = %s",
            (conversation_id,),
        )

    def add_message(
        self,
        conversation_id: int,
        role: MessageRole,
        content: str,
        *,
        provider: str | None = None,
        model: str | None = None,
    ) -> LoggedMessage:
        """Store a message, redacted. It belongs to the conversation's user."""
        content = redacted_value(self.redactor, content)
        with self.database.transaction() as connection:
            row = connection.execute(
                "INSERT INTO messages (conversation_id, user_id, role, content, provider, model)"
                " SELECT id, user_id, %s, %s, %s, %s FROM conversations WHERE id = %s"
                f" RETURNING {_MESSAGE}",
                (role, content, provider, model, conversation_id),
            ).fetchone()
        if row is None:
            raise LookupError("No such conversation")
        return _message(row)

    def messages(self, conversation_id: int) -> list[LoggedMessage]:
        """The messages of a conversation in the order they were stored."""
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {_MESSAGE} FROM messages WHERE conversation_id = %s"
                " ORDER BY created_at, id",
                (conversation_id,),
            ).fetchall()
        return [_message(row) for row in rows]

    def _update(self, statement: str, parameters: tuple) -> None:
        with self.database.transaction() as connection:
            if connection.execute(statement, parameters).rowcount == 0:
                raise LookupError("No such conversation")


def _message(row: tuple) -> LoggedMessage:
    message_id, created_at, conversation_id, role, content, provider, model = row
    return LoggedMessage(
        message_id, created_at, conversation_id, MessageRole(role), content, provider, model
    )
