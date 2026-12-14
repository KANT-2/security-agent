import pytest
from langchain_anthropic import ChatAnthropic
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_openai import ChatOpenAI

from agent.models import create_model


@pytest.mark.parametrize(
    ("spec", "key", "expected"),
    [
        ("anthropic:claude-opus-5-5", "ANTHROPIC_API_KEY", ChatAnthropic),
        ("openai:any-model", "OPENAI_API_KEY", ChatOpenAI),
        ("google_genai:any-model", "GOOGLE_API_KEY", ChatGoogleGenerativeAI),
    ],
)
def test_hosted_providers(spec, key, expected, monkeypatch):
    with pytest.raises(ValueError, match=key):
        create_model(spec)
    monkeypatch.setenv(key, "dummy")
    assert isinstance(create_model(spec), expected)
