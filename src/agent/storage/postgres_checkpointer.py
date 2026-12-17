from collections.abc import AsyncIterator, Sequence
from typing import Any

import psycopg
from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import (
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
)
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.serde.types import ERROR
from psycopg_pool import PoolTimeout

from agent.storage.database_error import DatabaseError


class PostgresCheckpointer(AsyncPostgresSaver):
    """The LangGraph checkpointer of the conversations, held to the rules of the other stores.

    - A database error in the methods the app uses is raised as DatabaseError without its cause,
      because psycopg's message can name the host and the user (AGENTS.md). Without this, an
      error while the pool is in use would reach the web server as it is.
    - A node's error is kept as its type only. LangGraph keeps a failed step's error to show it
      later, and its text can hold what the model never saw, such as the address in an SSH error
      or in a model's error. The stored conversation holds no more than the model saw (#46).
    """

    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        try:
            return await super().aget_tuple(config)
        except psycopg.Error as error:
            raise _failed(error) from None

    async def alist(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> AsyncIterator[CheckpointTuple]:
        try:
            async for saved in super().alist(config, filter=filter, before=before, limit=limit):
                yield saved
        except psycopg.Error as error:
            raise _failed(error) from None

    async def aput(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        try:
            return await super().aput(config, checkpoint, metadata, new_versions)
        except psycopg.Error as error:
            raise _failed(error) from None

    async def aput_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        kept = [
            (channel, _type_only(value) if channel == ERROR else value) for channel, value in writes
        ]
        try:
            await super().aput_writes(config, kept, task_id, task_path)
        except psycopg.Error as error:
            raise _failed(error) from None

    async def adelete_thread(self, thread_id: str) -> None:
        try:
            await super().adelete_thread(thread_id)
        except psycopg.Error as error:
            raise _failed(error) from None

    async def alist_checkpoint_ids(self) -> list[tuple[str, str, str]]:
        """(thread, checkpoint id, time) of every top-level checkpoint, oldest first in a thread.

        Reads no channel values, so listing the conversations stays light as they grow (#46).
        Checkpoint ids are made in time order, as the library's own listing relies on.
        """
        try:
            # The library's cursor: from a pool, with the row factory the library set.
            async with self._cursor() as cursor:
                await cursor.execute(
                    "SELECT thread_id, checkpoint_id, checkpoint ->> 'ts' AS ts FROM checkpoints"
                    " WHERE checkpoint_ns = '' ORDER BY thread_id, checkpoint_id"
                )
                rows = await cursor.fetchall()
        except psycopg.Error as error:
            raise _failed(error) from None
        return [(row["thread_id"], row["checkpoint_id"], row["ts"]) for row in rows]


def _failed(error: psycopg.Error) -> DatabaseError:
    if isinstance(error, PoolTimeout):
        return DatabaseError("No database connection became free in time")
    return DatabaseError(f"Could not use the stored conversations ({type(error).__name__})")


def _type_only(error: Any) -> str:
    """What is kept of a step's error. LangGraph reads it back as Exception(text)."""
    return type(error).__name__ if isinstance(error, BaseException) else "Error"
