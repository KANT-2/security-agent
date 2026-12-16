import pytest
from langchain_core.messages import HumanMessage

from agent.models import (
    PROVIDERS,
    ModelProvider,
    ModelTask,
    ReasoningEffort,
    create_model,
    create_task_model,
    effort_settings,
)

LOW, MEDIUM, HIGH = ReasoningEffort


@pytest.fixture(autouse=True)
def keys(monkeypatch):
    for key in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.setenv(key, "dummy")
    monkeypatch.setenv("OPENAI_COMPATIBLE_BASE_URL", "http://127.0.0.1:1/v1")


def test_default_effort_of_each_task():
    assert {task: task.effort for task in ModelTask} == {
        ModelTask.CHAT: None,
        ModelTask.CLASSIFY: LOW,
        ModelTask.WRITE_CHECK: HIGH,
        ModelTask.EXPLAIN: MEDIUM,
        ModelTask.SUMMARIZE: LOW,
    }


@pytest.mark.parametrize(
    ("spec", "task", "expected"),
    [
        ("anthropic:claude-opus-5-5", ModelTask.WRITE_CHECK, {"reasoning_effort": "high"}),
        ("openai:gpt-5", ModelTask.CLASSIFY, {"reasoning_effort": "low"}),
        ("google_genai:gemini-3-pro-preview", ModelTask.WRITE_CHECK, {"reasoning_effort": "high"}),
        # The profile lists only low and high for this model.
        ("google_genai:gemini-3-pro-preview", ModelTask.EXPLAIN, {}),
        # The profile has no effort levels for these models, so nothing is sent.
        ("anthropic:claude-haiku-5-5", ModelTask.EXPLAIN, {}),
        ("openai:gpt-4.1", ModelTask.EXPLAIN, {}),
        # A conversation has no task default: the user picks its effort.
        ("anthropic:claude-opus-5-5", ModelTask.CHAT, {}),
    ],
)
def test_effort_is_sent_only_when_the_model_lists_it(spec, task, expected):
    assert effort_settings(spec, create_model(spec), task) == expected


def test_each_provider_turns_the_effort_into_its_own_option():
    message = [HumanMessage("Hi")]
    settings = {"reasoning_effort": "low"}

    anthropic = create_model("anthropic:claude-opus-5-5")._get_request_payload(message, **settings)
    assert anthropic["output_config"] == {"effort": "low"}

    openai = create_model("openai:gpt-5")._get_request_payload(message, **settings)
    assert openai["reasoning_effort"] == "low"

    google = create_model("google_genai:gemini-3-pro-preview")._prepare_request(message, **settings)
    assert google["config"].thinking_config.thinking_level.value == "LOW"

    compatible = create_model("openai_compatible:qwen3:8b")._get_request_payload(
        message, **settings
    )
    assert compatible["reasoning_effort"] == "low"


def test_compatible_server_gets_the_effort_only_when_enabled(monkeypatch):
    spec = "openai_compatible:qwen3:8b"
    model = create_model(spec)
    assert effort_settings(spec, model, ModelTask.EXPLAIN) == {}

    monkeypatch.setenv("OPENAI_COMPATIBLE_REASONING_EFFORT", "true")
    assert effort_settings(spec, model, ModelTask.EXPLAIN) == {"reasoning_effort": "medium"}


def test_task_model_is_bound_to_the_task_effort():
    model = create_task_model("anthropic:claude-opus-5-5", ModelTask.WRITE_CHECK)
    assert model.kwargs == {"reasoning_effort": "high"}


def test_tools_are_bound_together_with_the_effort():
    """Tools bound to create_task_model's result lose the effort (#90), so bind both at once.

    If the first assertion fails, LangChain keeps the effort now and the note in
    create_task_model and docs/design/reasoning-effort.md can go.
    """
    spec = "anthropic:claude-opus-5-5"
    answer = {"name": "answer", "description": "The answer", "input_schema": {"type": "object"}}

    lost = create_task_model(spec, ModelTask.CLASSIFY).bind_tools([answer])
    assert "reasoning_effort" not in lost.kwargs

    model = create_model(spec)
    kept = model.bind_tools([answer], **effort_settings(spec, model, ModelTask.CLASSIFY))
    assert kept.kwargs["reasoning_effort"] == "low"


def test_providers_that_say_nothing_get_no_effort(monkeypatch):
    class Provider(ModelProvider):
        name = label = destination = "plain"

        def missing_setting(self):
            return None

        def create(self, model, **kwargs):
            return create_model("anthropic:claude-opus-5-5")

    monkeypatch.setitem(PROVIDERS, "plain", Provider())
    assert create_task_model("plain:any", ModelTask.WRITE_CHECK).kwargs == {}
