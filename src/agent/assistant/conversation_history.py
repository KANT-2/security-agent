from datetime import datetime
from typing import Any

from langchain_core.messages import AIMessage, AnyMessage, HumanMessage
from langgraph.checkpoint.base import BaseCheckpointSaver, CheckpointTuple

from agent.assistant.conversation_summary import ConversationSummary
from agent.assistant.system_prompt_middleware import SUMMARY_SOURCE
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
        titles: dict[str, tuple[str, str]] = {}
        async for saved in self._checkpointer.alist(None):
            configurable = saved.config["configurable"]
            if configurable.get("checkpoint_ns"):
                continue
            thread = configurable["thread_id"]
            if thread not in latest or saved.checkpoint["ts"] > latest[thread].checkpoint["ts"]:
                latest[thread] = saved
            _keep_first_title(titles, thread, saved)
        summaries = [
            ConversationSummary(thread, title, datetime.fromisoformat(saved.checkpoint["ts"]))
            for thread, saved in latest.items()
            if (title := titles.get(thread, ("", ""))[1])
        ]
        return sorted(summaries, key=lambda summary: summary.updated, reverse=True)

    async def transcript(self, thread_id: str) -> Transcript | None:
        """The conversation, or None if there is no such conversation."""
        saved = await self._checkpointer.aget_tuple({"configurable": {"thread_id": thread_id}})
        if saved is None:
            return None
        titles: dict[str, tuple[str, str]] = {}
        async for earlier in self._checkpointer.alist({"configurable": {"thread_id": thread_id}}):
            _keep_first_title(titles, thread_id, earlier)
        messages = _messages(saved)
        requests = tuple(
            {"id": pending.id, **pending.value}
            for _, channel, value in saved.pending_writes or ()
            if channel == INTERRUPT
            for pending in value
        )
        title = titles.get(thread_id, ("", ""))[1]
        return Transcript(thread_id, title, _entries(messages), requests)

    async def delete(self, thread_id: str) -> None:
        await self._checkpointer.adelete_thread(thread_id)


def _keep_first_title(
    titles: dict[str, tuple[str, str]], thread_id: str, saved: CheckpointTuple
) -> None:
    """Keep (time, title) from the earliest checkpoint of the conversation that has a title.

    The latest checkpoint is not enough: compaction deletes the first messages (#51).
    """
    when = saved.checkpoint["ts"]
    if thread_id in titles and titles[thread_id][0] <= when:
        return
    if title := _title(_messages(saved)):
        titles[thread_id] = (when, title)

    def get(self, thread_id: str) -> str:
        return self._found.get(thread_id, ("", ""))[1]


def _messages(saved: CheckpointTuple) -> list[AnyMessage]:
    """The messages, without the summary of a compacted conversation (#51).

    The summary was written for the model, not by the user, so it is neither shown nor taken as
    the title. The messages it replaced are no longer in the state.
    """
    messages = saved.checkpoint["channel_values"].get("messages", [])
    return [m for m in messages if m.additional_kwargs.get("lc_source") != SUMMARY_SOURCE]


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
