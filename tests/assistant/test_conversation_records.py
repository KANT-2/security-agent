from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import create_autospec
from uuid import uuid4

import psycopg
import pytest

from agent.assistant import (
    ConversationStore,
    MessageRole,
    ModelCallLog,
    ModelCallOutcome,
    ModelCallRecord,
    Redactor,
    ToolCallLog,
    ToolCallRecord,
    ToolCallStatus,
)
from agent.models import ModelTask, ReasoningEffort
from agent.servers import Server, ServerStore
from agent.storage import Database
from agent.users import UserStore

NOW = datetime.now(UTC)
LOG_TABLES = ("messages", "tool_calls", "model_calls")


@pytest.fixture
def redactor():
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = [
        Server("web1", "10.0.0.5", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")
    ]
    return Redactor(servers)


@pytest.fixture
def conversations(database, empty_database, redactor):
    return ConversationStore(database, redactor)


@pytest.fixture
def alice(database, conversations):
    return UserStore(database).sign_up("alice").id


def _tool_call(message, at=NOW, **changes):
    fields = {
        "message_id": message.id,
        "message_at": message.created_at,
        "tool": "scan_server",
        "arguments": {"name": "web1"},
        "result": "web1: no findings",
        "status": ToolCallStatus.SUCCESS,
        "started_at": at,
        "ended_at": at + timedelta(seconds=2),
    }
    return ToolCallRecord(**(fields | changes))


def _model_call(conversation_id=None, message=None, at=NOW, **changes):
    fields = {
        "at": at,
        "task": ModelTask.CHAT,
        "provider": "openai",
        "model": "gpt-test",
        "input_tokens": 120,
        "output_tokens": 30,
        "duration_ms": 850,
        "outcome": ModelCallOutcome.ANSWER,
        "effort": ReasoningEffort.LOW,
        "conversation_id": conversation_id,
        "message_id": message.id if message else None,
        "message_at": message.created_at if message else None,
        "langsmith_run_id": uuid4(),
    }
    return ModelCallRecord(**(fields | changes))


def test_conversation_is_stored_with_its_messages_and_calls(database, conversations, alice):
    """Messages, tool calls and model calls of a conversation read back in order."""
    conversation = conversations.start(alice, "thread-1", "Is web1 safe?")
    asked = conversations.add_message(conversation.id, MessageRole.USER, "Is web1 safe?")
    answer = conversations.add_message(
        conversation.id,
        MessageRole.ASSISTANT,
        "web1 has no findings.",
        provider="openai",
        model="gpt-test",
    )
    result = conversations.add_message(conversation.id, MessageRole.RESULT, "Nightly: ok")
    tools, models = ToolCallLog(database, conversations.redactor), ModelCallLog(database)
    call = _tool_call(answer)
    tools.add(call)
    usage = _model_call(conversation.id, answer)
    models.add(usage)
    models.add(_model_call(None, task=ModelTask.CLASSIFY))

    reopened = ConversationStore(database, conversations.redactor)
    assert reopened.get("thread-1") == conversation
    assert reopened.of_user(alice) == [conversation]
    assert reopened.messages(conversation.id) == [asked, answer, result]
    assert answer.provider == "openai" and asked.model is None
    assert tools.of_conversation(conversation.id) == [call]
    assert models.of_conversation(conversation.id) == [usage]
    with database.transaction() as connection:
        owners = connection.execute("SELECT DISTINCT user_id FROM messages").fetchall()
        assert owners == [(alice,)]
        assert connection.execute("SELECT count(*) FROM model_calls").fetchone() == (2,)


def test_addresses_are_stored_as_server_names(database, conversations, alice):
    """A registered server's address typed by the user is kept only as its name (SEC-04)."""
    conversation = conversations.start(alice, "thread-1", "Scan 10.0.0.5")
    message = conversations.add_message(conversation.id, MessageRole.USER, "Scan 10.0.0.5:22")
    ToolCallLog(database, conversations.redactor).add(
        _tool_call(message, arguments={"name": "10.0.0.5"}, result="10.0.0.5: 1 finding")
    )
    conversations.rename(conversation.id, "About 10.0.0.5")
    with database.transaction() as connection:
        stored = connection.execute(
            "SELECT title FROM conversations UNION ALL SELECT content FROM messages"
            " UNION ALL SELECT arguments::text || result FROM tool_calls"
        ).fetchall()
    assert stored == [("About web1",), ("Scan web1:22",), ('{"name": "web1"}web1: 1 finding',)]


def test_model_calls_hold_no_body(database):
    """Only usage: no column for a prompt, an answer or an error message."""
    with database.transaction() as connection:
        columns = connection.execute(
            "SELECT column_name FROM information_schema.columns"
            " WHERE table_name = 'model_calls' ORDER BY ordinal_position"
        ).fetchall()
    assert [c for (c,) in columns] == [
        "id",
        "at",
        "message_id",
        "message_at",
        "conversation_id",
        "task",
        "provider",
        "model",
        "effort",
        "input_tokens",
        "output_tokens",
        "duration_ms",
        "outcome",
        "langsmith_run_id",
    ]


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE messages SET content = 'changed'",
        "DELETE FROM messages",
        "UPDATE tool_calls SET result = 'changed'",
        "DELETE FROM tool_calls",
        "UPDATE model_calls SET input_tokens = 0",
        "DELETE FROM model_calls",
        "DELETE FROM conversations",
        "UPDATE conversations SET user_id = user_id + 1",
        "UPDATE conversations SET thread_id = 'thread-2'",
    ],
)
def test_app_cannot_change_or_delete_the_record(database, conversations, alice, statement):
    conversation = conversations.start(alice, "thread-1", "t")
    message = conversations.add_message(conversation.id, MessageRole.USER, "hi")
    ToolCallLog(database, conversations.redactor).add(_tool_call(message))
    ModelCallLog(database).add(_model_call(conversation.id, message))
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(statement)


def test_archived_conversation_keeps_its_messages(conversations, alice):
    conversation = conversations.start(alice, "thread-1", "t")
    conversations.add_message(conversation.id, MessageRole.USER, "hi")
    conversations.archive(conversation.id)
    conversations.archive(conversation.id)
    [archived] = conversations.of_user(alice)
    assert archived.archived_at is not None
    assert [m.content for m in conversations.messages(conversation.id)] == ["hi"]


def test_each_thread_is_one_conversation(conversations, alice):
    conversations.start(alice, "thread-1", "t")
    with pytest.raises(ValueError, match="already uses that thread"):
        conversations.start(alice, "thread-1", "again")


def test_unknown_owners_are_rejected(database, conversations, alice):
    with pytest.raises(LookupError, match="No such user"):
        conversations.start(alice + 1, "thread-1", "t")
    with pytest.raises(LookupError, match="No such conversation"):
        conversations.add_message(1, MessageRole.USER, "hi")
    with pytest.raises(LookupError, match="No such conversation"):
        conversations.archive(1)
    conversation = conversations.start(alice, "thread-1", "t")
    message = conversations.add_message(conversation.id, MessageRole.USER, "hi")
    with pytest.raises(LookupError, match="No such message"):
        ToolCallLog(database, conversations.redactor).add(
            _tool_call(message, message_at=message.created_at + timedelta(seconds=1))
        )
    with pytest.raises(LookupError, match="No such conversation"):
        ModelCallLog(database).add(_model_call(conversation.id + 1))
    with pytest.raises(ValueError, match="Invalid model call"):
        ModelCallLog(database).add(_model_call(conversation.id, input_tokens=-1))
    assert conversations.get("thread-2") is None


def test_a_time_without_a_partition_is_not_taken_for_a_wrong_value(database, conversations, alice):
    """Postgres reports a missing partition as a check violation, but no CHECK failed."""
    conversation = conversations.start(alice, "thread-1", "t")
    message = conversations.add_message(conversation.id, MessageRole.USER, "hi")
    long_ago = NOW - timedelta(days=400)
    with pytest.raises(psycopg.errors.CheckViolation, match="no partition"):
        ToolCallLog(database, conversations.redactor).add(_tool_call(message, long_ago))
    with pytest.raises(psycopg.errors.CheckViolation, match="no partition"):
        ModelCallLog(database).add(_model_call(conversation.id, at=long_ago))


def test_redacting_does_not_need_a_second_connection(postgres, empty_database):
    """The servers are read before a connection is held, so one connection is enough."""
    with Database(postgres.app_url, max_size=1, timeout=2) as single:
        ServerStore(single).add(
            Server("web1", "10.0.0.5", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")
        )
        redactor = Redactor(ServerStore(single))
        store = ConversationStore(single, redactor)
        user = UserStore(single).sign_up("alice").id
        conversation = store.start(user, "thread-1", "check 10.0.0.5")
        store.rename(conversation.id, "10.0.0.5 again")
        message = store.add_message(conversation.id, MessageRole.USER, "is 10.0.0.5 safe?")
        ToolCallLog(single, redactor).add(_tool_call(message, result="10.0.0.5: ok"))
        assert store.messages(conversation.id)[0].content == "is web1 safe?"
        assert store.get("thread-1").title == "web1 again"


def test_calls_go_to_the_partition_of_their_month(database, conversations, alice):
    conversation = conversations.start(alice, "thread-1", "t")
    message = conversations.add_message(conversation.id, MessageRole.USER, "hi")
    this_month = NOW.replace(day=1, hour=12)
    last_month = (this_month - timedelta(days=1)).replace(day=1)
    for at in (last_month, this_month):
        ToolCallLog(database, conversations.redactor).add(_tool_call(message, at))
        ModelCallLog(database).add(_model_call(conversation.id, at=at))
    with database.transaction() as connection:
        for table in ("tool_calls", "model_calls"):
            months = connection.execute(
                f"SELECT DISTINCT tableoid::regclass::text FROM {table}"
            ).fetchall()
            assert sorted(m for (m,) in months) == [
                f"{table}_y{at:%Y}m{at:%m}" for at in (last_month, this_month)
            ]


def test_model_call_belongs_to_the_conversation_of_its_message(database, conversations, alice):
    first = conversations.start(alice, "thread-1", "t")
    second = conversations.start(alice, "thread-2", "t")
    message = conversations.add_message(first.id, MessageRole.ASSISTANT, "hi")
    models = ModelCallLog(database)
    with pytest.raises(ValueError, match="another conversation"):
        models.add(_model_call(second.id, message))
    with pytest.raises(LookupError, match="No such message"):
        models.add(_model_call(None, message, message_at=message.created_at + timedelta(1)))
    models.add(_model_call(None, message))
    [stored] = models.of_conversation(first.id)
    assert (stored.conversation_id, stored.effort) == (first.id, ReasoningEffort.LOW)


def test_task_is_checked_in_code(database, conversations, alice):
    """A task outside ModelTask is refused without a CHECK in the table."""
    with pytest.raises(ValueError):
        ModelCallLog(database).add(_model_call(task="translate"))
    with database.transaction() as connection:
        checks = connection.execute(
            "SELECT conname FROM pg_constraint WHERE conrelid = 'model_calls'::regclass"
            " AND contype = 'c'"
        ).fetchall()
    assert ("model_calls_task_check",) not in checks
