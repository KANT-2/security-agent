import json
import re

import pytest
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessageChunk
from langchain_core.outputs import ChatGenerationChunk

from agent.models import PROVIDERS, ModelProvider


@pytest.fixture
def add_model(monkeypatch):
    """Register a model that gives the listed replies. An exception is raised instead.

    `add.sent` records the messages of each call and `add.efforts` its reasoning effort.
    """

    class Model(GenericFakeChatModel):
        def bind_tools(self, tools, **kwargs):
            # Keep the call settings, such as reasoning_effort, as real models do.
            return self.bind(**kwargs)

        def _generate(self, messages, *args, **kwargs):
            sent.append(messages)
            efforts.append(kwargs.get("reasoning_effort"))
            return super()._generate(messages, *args, **kwargs)

        def _stream(self, messages, stop=None, run_manager=None, **kwargs):
            # Like a provider: the words first, then the tool calls and metadata in a last piece.
            [generation] = self._generate(messages, stop=stop, **kwargs).generations
            reply = generation.message
            for word in re.split(r"(\s)", reply.text) if reply.text else []:
                yield ChatGenerationChunk(message=AIMessageChunk(word, id=reply.id))
            calls = [
                {"name": c["name"], "args": json.dumps(c["args"]), "id": c["id"], "index": i}
                for i, c in enumerate(reply.tool_calls)
            ]
            last = AIMessageChunk(
                "",
                id=reply.id,
                tool_call_chunks=calls,
                response_metadata=reply.response_metadata,
                usage_metadata=reply.usage_metadata,
                chunk_position="last",
            )
            yield ChatGenerationChunk(message=last)

    class Provider(ModelProvider):
        destination = "test"

        def __init__(self, name, replies, supports_effort):
            self.name = self.label = name
            self.replies = replies
            self.supports_effort = supports_effort

        def missing_setting(self):
            return None

        def create(self, model, **kwargs):
            return Model(messages=self.replies)

        def effort_settings(self, model, effort):
            return {"reasoning_effort": effort.value} if self.supports_effort else {}

    sent = []
    efforts = []

    def add(name, *replies, supports_effort=False):
        def stream():
            for reply in replies:
                if isinstance(reply, Exception):
                    raise reply
                yield reply

        monkeypatch.setitem(PROVIDERS, name, Provider(name, stream(), supports_effort))
        return f"{name}:model"

    add.sent = sent
    add.efforts = efforts
    return add
