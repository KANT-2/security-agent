from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime
from typing import Any

from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, ToolMessage
from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import BaseCheckpointSaver, CheckpointTuple

from agent.assistant.conversation_summary import ConversationSummary
from agent.assistant.logged_message import LoggedMessage
from agent.assistant.posted_result import PostedResult
from agent.assistant.results_message import result_ids
from agent.assistant.safety_claims import SafetyClaims
from agent.assistant.system_prompt_middleware import SUMMARY_SOURCE
from agent.assistant.tool_outcome import ToolOutcome
from agent.assistant.transcript import Transcript
from agent.assistant.transcript_entry import TranscriptEntry
from agent.assistant.transcript_part import TranscriptPart
from agent.assistant.verdict_middleware import REPORT
from agent.storage import PostgresCheckpointer

# LangGraph keeps the requests a run is waiting on as pending writes to this channel.
INTERRUPT = "__interrupt__"
TITLE_LENGTH = 40


class ConversationHistory:
    """The conversations kept by the checkpointer, read without a model (WEB-01).

    Only what the screen showed while streaming is returned: the user's messages, the model's
    text and the names of the tools it ran. Tool inputs and outputs stay on the server. The
    summary of a compacted conversation (#51) was written for the model, so it is not shown.
    """

    def __init__(self, checkpointer: BaseCheckpointSaver[Any]) -> None:
        self._checkpointer = checkpointer

    async def summaries(self) -> list[ConversationSummary]:
        """Every conversation with a message, most recently changed first.

        From Postgres only the ids and times of the checkpoints are listed, and a title is read
        from the first checkpoints of its conversation. Reading every checkpoint of every
        conversation gets slow as they grow (#46).
        """
        if isinstance(self._checkpointer, PostgresCheckpointer):
            summaries = await self._listed(self._checkpointer)
        else:
            summaries = await self._read_all()
        return sorted(summaries, key=lambda summary: summary.updated, reverse=True)

    async def _listed(self, checkpointer: PostgresCheckpointer) -> list[ConversationSummary]:
        ids: dict[str, list[tuple[str, str]]] = {}
        for thread, checkpoint_id, ts in await checkpointer.alist_checkpoint_ids():
            ids.setdefault(thread, []).append((checkpoint_id, ts))
        summaries = []
        for thread, saved in ids.items():
            if title := await self._first_title(
                thread, [checkpoint_id for checkpoint_id, _ in saved]
            ):
                updated = datetime.fromisoformat(max(ts for _, ts in saved))
                summaries.append(ConversationSummary(thread, title, updated))
        return summaries

    async def _first_title(self, thread_id: str, oldest_first: list[str]) -> str:
        """The title in the earliest checkpoint that has one: compaction deletes the first messages.

        The first turn's checkpoints come first, so one or two are read.
        """
        for checkpoint_id in oldest_first:
            config: RunnableConfig = {
                "configurable": {
                    "thread_id": thread_id,
                    "checkpoint_ns": "",
                    "checkpoint_id": checkpoint_id,
                }
            }
            saved = await self._checkpointer.aget_tuple(config)
            if saved is not None and (title := _title(_stored(saved))):
                return title
        return ""

    async def _read_all(self) -> list[ConversationSummary]:
        """For checkpointers other than Postgres, such as the web tests' InMemorySaver."""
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
        return [
            ConversationSummary(thread, title, datetime.fromisoformat(saved.checkpoint["ts"]))
            for thread, saved in latest.items()
            if (title := titles.get(thread, ("", ""))[1])
        ]

    async def transcript(
        self, thread_id: str, results: Sequence[LoggedMessage] = ()
    ) -> Transcript | None:
        """The whole conversation, or None if there is no such conversation.

        The parts compaction (#51) took out of the state are shown too. `results` are those
        posted in a main conversation (WEB-02): each is shown where the model read it, and the
        ones it has not read yet come last. A main conversation with results and no turn yet is
        not None.
        """
        config: RunnableConfig = {"configurable": {"thread_id": thread_id, "checkpoint_ns": ""}}
        saved = await self._checkpointer.aget_tuple(config)
        if saved is None:
            if not results:
                return None
            return Transcript(thread_id, "", _with_results((), results))
        messages = await self._all_messages(config, saved)
        requests = tuple(
            {"id": pending.id, **pending.value}
            for _, channel, value in saved.pending_writes or ()
            if channel == INTERRUPT
            for pending in value
        )
        entries = _with_results(_entries(messages), results)
        return Transcript(thread_id, _title(messages) or "", entries, requests)

    async def delete(self, thread_id: str) -> None:
        await self._checkpointer.adelete_thread(thread_id)

    async def _all_messages(
        self, config: RunnableConfig, latest: CheckpointTuple
    ) -> list[AnyMessage]:
        """Every message of the conversation in order, without summaries.

        Compaction deletes the summarized messages from the state, but the checkpoints before it
        still hold them for the retention period of #46. So for each summary, the messages are
        read from the last checkpoint without it, as far back as there are summaries. A
        conversation that was never compacted needs only its latest checkpoint. Parts whose
        checkpoints are gone are left out.
        """
        parts = [_stored(latest)]
        summary = _summary_id(parts[0])
        if summary is None:
            return _joined(parts)
        # Newest first.
        async for saved in self._checkpointer.alist(config):
            older = _stored(saved)
            if any(message.id == summary for message in older):
                continue
            parts.append(older)
            summary = _summary_id(older)
            if summary is None:
                break
        return _joined(parts)


def _keep_first_title(
    titles: dict[str, tuple[str, str]], thread_id: str, saved: CheckpointTuple
) -> None:
    """Keep (time, title) from the earliest checkpoint of the conversation that has a title.

    The latest checkpoint is not enough: compaction deletes the first messages (#51).
    """
    when = saved.checkpoint["ts"]
    if thread_id in titles and titles[thread_id][0] <= when:
        return
    if title := _title(_stored(saved)):
        titles[thread_id] = (when, title)


def _stored(saved: CheckpointTuple) -> list[AnyMessage]:
    """The messages in the state of a checkpoint, summaries included."""
    return saved.checkpoint["channel_values"].get("messages", [])


def _is_summary(message: AnyMessage) -> bool:
    return message.additional_kwargs.get("lc_source") == SUMMARY_SOURCE


def _with_results(
    entries: Sequence[TranscriptEntry], results: Sequence[LoggedMessage]
) -> tuple[TranscriptEntry, ...]:
    """The entries with each result where the model read it, and the rest after them.

    A result the model read is a placeholder entry until here. One it read without a placeholder
    left, as when the checkpoints of a compacted part are gone, comes last too, so none is lost.
    """
    posted = {message.id: message for message in results}
    shown: set[int] = set()
    joined: list[TranscriptEntry] = []
    for entry in entries:
        if entry.role != "result":
            joined.append(entry)
        elif entry.result_id in posted and entry.result_id not in shown:
            shown.add(entry.result_id)
            joined.append(_result(posted[entry.result_id]))
    joined += [_result(message) for message in results if message.id not in shown]
    return tuple(joined)


def _result(message: LoggedMessage) -> TranscriptEntry:
    result = PostedResult.from_json(message.content)
    return TranscriptEntry("result", (), result, message.id, message.created_at)


def _summary_id(messages: list[AnyMessage]) -> str | None:
    return next((message.id for message in messages if _is_summary(message)), None)


def _joined(parts: list[list[AnyMessage]]) -> list[AnyMessage]:
    """The messages of the parts, newest part first, joined in order without summaries.

    The parts overlap: messages compaction kept are in both. Each is taken once, where it first
    appeared, as it was last stored. Messages without an id are taken as they are.
    """
    newest: dict[str, AnyMessage] = {}
    for part in parts:
        for message in part:
            if message.id is not None:
                newest.setdefault(message.id, message)
    joined: list[AnyMessage] = []
    seen: set[str] = set()
    for part in reversed(parts):
        for message in part:
            if _is_summary(message) or message.id in seen:
                continue
            if message.id is not None:
                seen.add(message.id)
                message = newest[message.id]
            joined.append(message)
    return joined


def _title(messages: list[AnyMessage]) -> str | None:
    """The user's first message, shortened. A summary is not the user's."""
    first = next(
        (
            m
            for m in messages
            if isinstance(m, HumanMessage) and not _is_summary(m) and result_ids(m) is None
        ),
        None,
    )
    if first is None:
        return None
    text = " ".join(str(first.text).split())
    return text if len(text) <= TITLE_LENGTH else text[: TITLE_LENGTH - 1] + "…"


def _entries(messages: list[AnyMessage]) -> tuple[TranscriptEntry, ...]:
    outcomes = {m.tool_call_id: ToolOutcome.of(m) for m in messages if isinstance(m, ToolMessage)}
    entries: list[TranscriptEntry] = []
    for message in messages:
        if isinstance(message, ToolMessage):
            # The verdict a tool made, kept as JSON beside its text (VerdictMiddleware).
            if isinstance(message.artifact, dict) and entries and entries[-1].role == "agent":
                report = REPORT.validate_python(message.artifact)
                entries[-1] = replace(entries[-1], reports=(*entries[-1].reports, report))
        elif (ids := result_ids(message)) is not None:
            # Filled in with the results themselves by _with_results.
            entries += [TranscriptEntry("result", (), result_id=i) for i in ids]
        elif isinstance(message, HumanMessage):
            entries.append(TranscriptEntry("user", (TranscriptPart("text", str(message.text)),)))
        elif isinstance(message, AIMessage):
            parts = [TranscriptPart("text", str(message.text))] if message.text else []
            parts += [
                TranscriptPart("tool", tool=call["name"], outcome=outcomes.get(call["id"]))
                for call in message.tool_calls
            ]
            if entries and entries[-1].role == "agent":
                entries[-1] = replace(entries[-1], parts=entries[-1].parts + tuple(parts))
            elif parts:
                entries.append(TranscriptEntry("agent", tuple(parts)))
    return tuple(replace(entry, contradicts=_contradicts(entry)) for entry in entries)


def _contradicts(entry: TranscriptEntry) -> bool:
    """As Assistant.stream tells it of a turn: by the text the answer ends with (AGT-02)."""
    if not entry.reports or not entry.parts or entry.parts[-1].kind != "text":
        return False
    return bool(SafetyClaims.of(entry.reports).find(entry.parts[-1].text))
