import pytest
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel

from agent.models import PROVIDERS, ModelProvider


@pytest.fixture
def add_model(monkeypatch):
    """Register a model that gives the listed replies. An exception is raised instead."""

    class Model(GenericFakeChatModel):
        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, *args, **kwargs):
            sent.append(messages)
            return super()._generate(messages, *args, **kwargs)

    class Provider(ModelProvider):
        destination = "test"

        def __init__(self, name, replies):
            self.name = self.label = name
            self.replies = replies

        def missing_setting(self):
            return None

        def create(self, model, **kwargs):
            return Model(messages=self.replies)

    sent = []

    def add(name, *replies):
        def stream():
            for reply in replies:
                if isinstance(reply, Exception):
                    raise reply
                yield reply

        monkeypatch.setitem(PROVIDERS, name, Provider(name, stream()))
        return f"{name}:model"

    add.sent = sent
    return add
