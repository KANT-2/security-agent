from datetime import datetime
from typing import Any

from langchain_core.messages import AIMessage, AnyMessage, HumanMessage
from langgraph.checkpoint.base import BaseCheckpointSaver, CheckpointTuple

from agent.assistant.conversation_summary import ConversationSummary
from agent.assistant.transcript import Transcript
from agent.assistant.transcript_entry import TranscriptEntry
from agent.assistant.transcript_part import TranscriptPart

# LangGraph keeps the requests a run is waiting on as pending writes to this channel.
INTERRUPT = "__interrupt__"
TITLE_LENGTH = 40


class ConversationHistory:
    """The conversations kept by the checkpointer, read without a model (WEB-01).

    Only what the screen showed while streaming is returned: the user's messages, the model's
    text and the names of the tools it ran. Tool inputs and outputs stay on the server.
    """

    def __init__(self, checkpointer: BaseCheckpointSaver[Any]) -> None:
        self._checkpointer = checkpointer

    async def summaries(self) -> list[ConversationSummary]:
        """Every conversation with a message, most recently changed first."""
        latest: dict[str, CheckpointTuple] = {}
        async for saved in self._checkpointer.alist(None):
            configurable = saved.config["configurable"]
            if configurable.get("checkpoint_ns"):
                continue
            thread = configurable["thread_id"]
            if thread not in latest or saved.checkpoint["ts"] > latest[thread].checkpoint["ts"]:
                latest[thread] = saved
        summaries = [
            ConversationSummary(thread, title, datetime.fromisoformat(saved.checkpoint["ts"]))
            for thread, saved in latest.items()
            if (title := _title(_messages(saved)))
        ]
        return sorted(summaries, key=lambda summary: summary.updated, reverse=True)

    async def transcript(self, thread_id: str) -> Transcript | None:
        """The conversation, or None if there is no such conversation."""
        saved = await self._checkpointer.aget_tuple({"configurable": {"thread_id": thread_id}})
        if saved is None:
            return None
        messages = _messages(saved)
        requests = tuple(
            {"id": pending.id, **pending.value}
            for _, channel, value in saved.pending_writes or ()
            if channel == INTERRUPT
            for pending in value
        )
        return Transcript(thread_id, _title(messages) or "", _entries(messages), requests)

    async def delete(self, thread_id: str) -> None:
        await self._checkpointer.adelete_thread(thread_id)


def _messages(saved: CheckpointTuple) -> list[AnyMessage]:
    return saved.checkpoint["channel_values"].get("messages", [])


def _title(messages: list[AnyMessage]) -> str | None:
    first = next((m for m in messages if isinstance(m, HumanMessage)), None)
    if first is None:
        return None
    text = " ".join(str(first.text).split())
    return text if len(text) <= TITLE_LENGTH else text[: TITLE_LENGTH - 1] + "…"


def _entries(messages: list[AnyMessage]) -> tuple[TranscriptEntry, ...]:
    entries: list[TranscriptEntry] = []
    for message in messages:
        if isinstance(message, HumanMessage):
            entries.append(TranscriptEntry("user", (TranscriptPart("text", str(message.text)),)))
        elif isinstance(message, AIMessage):
            parts = [TranscriptPart("text", str(message.text))] if message.text else []
            parts += [TranscriptPart("tool", tool=call["name"]) for call in message.tool_calls]
            if entries and entries[-1].role == "agent":
                entries[-1] = TranscriptEntry("agent", entries[-1].parts + tuple(parts))
            elif parts:
                entries.append(TranscriptEntry("agent", tuple(parts)))
    return tuple(entries)
