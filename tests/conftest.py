import json
import os
import re
from pathlib import Path
from unittest.mock import create_autospec

import pytest
from dotenv import dotenv_values
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessageChunk
from langchain_core.outputs import ChatGenerationChunk

from agent.access import OperatingSystem, SshSession
from agent.models import PROVIDERS, ModelProvider
from agent.servers import Server, ServerError, ServerStore

# Keep test runs from being sent to LangSmith.
os.environ["LANGSMITH_TRACING"] = "false"

SETTINGS = dotenv_values(Path(__file__).parents[1] / ".env.example")


@pytest.fixture(autouse=True)
def no_settings(monkeypatch):
    """Keep the developer's environment from changing results or exposing real keys to tests."""
    for name in SETTINGS:
        if not name.startswith("LANGSMITH_"):
            monkeypatch.delenv(name, raising=False)


@pytest.fixture
def servers():
    """A server store with db1 and web1 registered."""
    registered = {
        name: Server(name, f"{name}.internal", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")
        for name in ("db1", "web1")
    }

    def get(name):
        if name not in registered:
            raise ServerError(f"Unknown server {name!r}")
        return registered[name]

    store = create_autospec(ServerStore, instance=True)
    store.get.side_effect = get
    store.all.return_value = list(registered.values())
    return store


@pytest.fixture
def system(monkeypatch):
    """What detecting the operating system returns. Set `return_value` or `side_effect`."""
    detect = create_autospec(OperatingSystem.detect)
    detect.return_value = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
    monkeypatch.setattr(OperatingSystem, "detect", detect)
    return detect


@pytest.fixture
def open_session():
    session = create_autospec(SshSession, instance=True)
    session.__aenter__.return_value = session
    session.__aexit__.return_value = None
    return create_autospec(SshSession, return_value=session)


@pytest.fixture
def add_model(monkeypatch):
    """Register a model that gives the listed replies. An exception is raised instead.

    The model's profile lists reasoning effort low and high. `add.sent` records the messages of
    each call and `add.efforts` its reasoning effort. With `supports_effort` the provider also
    gives the effort of a task (ModelTask).
    """
    PROFILE = {"reasoning_effort_levels": ["low", "high"], "reasoning_effort_default": "low"}

    class Model(GenericFakeChatModel):
        def bind_tools(self, tools, **kwargs):
            # Keep the call settings, such as reasoning_effort, as real models do.
            return self.bind(**kwargs)

        def _generate(self, messages, *args, **kwargs):
            sent.append(messages)
            efforts.append(kwargs.get("reasoning_effort"))
            return super()._generate(messages, *args, **kwargs)

        def _stream(self, messages, stop=None, run_manager=None, **kwargs):
            """Stream word by word like a real model, keeping tool calls and metadata."""
            [generation] = self._generate(messages, stop, run_manager, **kwargs).generations
            message = generation.message
            words = re.split(r"(\s)", message.text) if message.text else [""]
            for index, word in enumerate(words):
                last = index == len(words) - 1
                calls = [
                    {"name": c["name"], "args": json.dumps(c["args"]), "id": c["id"], "index": i}
                    for i, c in enumerate(message.tool_calls)
                ]
                chunk = AIMessageChunk(
                    content=word,
                    id=message.id,
                    tool_call_chunks=calls if last else [],
                    response_metadata=message.response_metadata if last else {},
                    chunk_position="last" if last else None,
                )
                if run_manager:
                    run_manager.on_llm_new_token(word, chunk=ChatGenerationChunk(message=chunk))
                yield ChatGenerationChunk(message=chunk)

    class Provider(ModelProvider):
        destination = "test"

        def __init__(self, name, replies, supports_effort):
            self.name = self.label = name
            self.replies = replies
            self.supports_effort = supports_effort

        def missing_setting(self):
            return None

        def create(self, model, **kwargs):
            return Model(messages=self.replies, profile=PROFILE)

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
