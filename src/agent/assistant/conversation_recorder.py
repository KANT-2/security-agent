import logging
from collections.abc import Sequence
from datetime import UTC, datetime

from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, ToolMessage

from agent.assistant.conversation_store import ConversationStore
from agent.assistant.logged_conversation import LoggedConversation
from agent.assistant.logged_message import LoggedMessage
from agent.assistant.message_role import MessageRole
from agent.assistant.model_call_log import ModelCallLog
from agent.assistant.model_call_record import ModelCallRecord
from agent.assistant.results_message import RESULTS_SOURCE
from agent.assistant.system_prompt_middleware import SUMMARY_SOURCE
from agent.assistant.task_context import TaskContext
from agent.assistant.tool_call_log import ToolCallLog
from agent.assistant.tool_call_record import ToolCallRecord
from agent.assistant.tool_call_status import ToolCallStatus

logger = logging.getLogger(__name__)

# How much of the first message names a new conversation.
_TITLE_LENGTH = 80
_UNTITLED = "Untitled conversation"


class ConversationRecorder:
    """Stores what a turn added to a user's conversation: its messages, tool calls and model
    calls (#69).

    Only turns with a user are stored: a conversation belongs to a user, and only that user reads
    it on the page (WEB-01). The web page's turns are the signed-in user's, or in development the
    first administrator's (Application.page_user). A conversation the page started for its user
    has an empty title until its first turn gives one. A record is only a record, so failing to
    store it never stops the answer: the failure is logged with its type alone, as its message can
    hold connection details.
    Everything is redacted by the stores before it is kept (SEC-04).
    """

    def __init__(
        self, conversations: ConversationStore, tool_calls: ToolCallLog, model_calls: ModelCallLog
    ) -> None:
        self.conversations = conversations
        self.tool_calls = tool_calls
        self.model_calls = model_calls

    def record(
        self,
        thread_id: str,
        user: int,
        spec: str,
        messages: Sequence[AnyMessage],
        seen: set[str | None],
        context: TaskContext,
    ) -> None:
        """Store the turn of `user` in `thread_id`, made with the model `spec`.

        `messages` is the whole conversation after the turn and `seen` the ids of those before it.
        """
        try:
            self._record(thread_id, user, spec, messages, seen, context)
        except Exception as error:  # noqa: BLE001 - a record must not end the turn.
            logger.warning("Could not store the turn of a conversation (%s)", type(error).__name__)

    def _record(
        self,
        thread_id: str,
        user: int,
        spec: str,
        messages: Sequence[AnyMessage],
        seen: set[str | None],
        context: TaskContext,
    ) -> None:
        new = [m for m in messages if m.id not in seen]
        conversation = self._conversation(thread_id, user, new)
        if conversation is None:
            return
        provider, _, model = spec.partition(":")
        # Read before this turn's messages are stored, so it is the message of an earlier turn.
        earlier = self._earlier_reply(conversation, new)
        stored: dict[str, LoggedMessage] = {}
        for message in new:
            if _is_summary(message):
                continue  # Written for the model by code (#51, WEB-02).
            if isinstance(message, HumanMessage):
                role, made_by = MessageRole.USER, {}
            elif isinstance(message, AIMessage):
                role, made_by = MessageRole.ASSISTANT, {"provider": provider, "model": model}
            else:
                continue
            logged = self.conversations.add_message(conversation.id, role, message.text, **made_by)
            if message.id is not None:
                stored[message.id] = logged
        self._tool_calls(messages, new, stored, earlier, context)
        for call in context.model_calls:
            reply = stored.get(call.reply_id) if call.reply_id is not None else None
            self.model_calls.add(
                ModelCallRecord(
                    call.at,
                    call.task,
                    provider,
                    model,
                    call.input_tokens,
                    call.output_tokens,
                    call.duration_ms,
                    call.outcome,
                    call.effort,
                    conversation.id,
                    reply.id if reply else None,
                    reply.created_at if reply else None,
                )
            )

    def _conversation(
        self, thread_id: str, user: int, new: Sequence[AnyMessage]
    ) -> LoggedConversation | None:
        """The stored conversation of the thread, started with the turn if there is none yet."""
        conversation = self.conversations.get(thread_id)
        if conversation is None:
            return self.conversations.start(user, thread_id, _title(new))
        if conversation.user_id != user:
            # A thread is one user's conversation: another user's turn is not mixed into it.
            logger.warning("Did not store a turn of another user's conversation")
            return None
        if not conversation.title:
            # Started by the page before its first turn, to say whose it is (WEB-01).
            self.conversations.rename(conversation.id, _title(new))
        return conversation

    def _tool_calls(
        self,
        messages: Sequence[AnyMessage],
        new: Sequence[AnyMessage],
        stored: dict[str, LoggedMessage],
        earlier: LoggedMessage | None,
        context: TaskContext,
    ) -> None:
        """Store each tool result of the turn under the stored message that asked for it.

        A message asking in an earlier turn is `earlier`: see _earlier_reply.
        """
        asked = {
            call["id"]: (message, call)
            for message in messages
            if isinstance(message, AIMessage)
            for call in message.tool_calls
        }
        for result in new:
            if not isinstance(result, ToolMessage) or result.tool_call_id not in asked:
                continue
            message, call = asked[result.tool_call_id]
            owner = stored.get(message.id, earlier) if message.id is not None else earlier
            if owner is None:
                continue
            timing = context.tool_calls.get(result.tool_call_id)
            now = datetime.now(UTC)
            failed = result.status == "error"
            self.tool_calls.add(
                ToolCallRecord(
                    owner.id,
                    owner.created_at,
                    call["name"],
                    call["args"],
                    result.text,
                    ToolCallStatus.ERROR if failed else ToolCallStatus.SUCCESS,
                    timing.started_at if timing else now,
                    timing.ended_at if timing else now,
                    timing.error_kind if timing else "",
                )
            )

    def _earlier_reply(
        self, conversation: LoggedConversation, new: Sequence[AnyMessage]
    ) -> LoggedMessage | None:
        """The stored message of the model that asked for this turn's first tool results.

        When a turn resumes after a question, the message that asked was stored by the turn
        before, and nothing of the model was stored after it: it is the last one stored. None
        when the turn needs no such message.
        """
        asked_now = {c["id"] for m in new if isinstance(m, AIMessage) for c in m.tool_calls}
        resumed = any(isinstance(m, ToolMessage) and m.tool_call_id not in asked_now for m in new)
        if not resumed:
            return None
        replies = [
            m
            for m in self.conversations.messages(conversation.id)
            if m.role is MessageRole.ASSISTANT
        ]
        return replies[-1] if replies else None


def _title(new: Sequence[AnyMessage]) -> str:
    """The start of the user's first message, on one line."""
    for message in new:
        if (
            isinstance(message, HumanMessage)
            and not _is_summary(message)
            and (text := " ".join(message.text.split()))
        ):
            return text if len(text) <= _TITLE_LENGTH else text[: _TITLE_LENGTH - 1] + "…"
    return _UNTITLED


def _is_summary(message: AnyMessage) -> bool:
    """Whether code wrote the message for the model: a summary (#51), or posted results, which
    are stored already (WEB-02).
    """
    return message.additional_kwargs.get("lc_source") in (SUMMARY_SOURCE, RESULTS_SOURCE)
