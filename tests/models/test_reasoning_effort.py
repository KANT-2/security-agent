import pytest
from langchain_core.messages import HumanMessage

from agent.models import (
    PROVIDERS,
    ModelProvider,
    ModelTask,
    ReasoningEffort,
    conversation_settings,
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


HOSTED = ["anthropic:claude-opus-5-5", "openai:gpt-5.4", "google_genai:gemini-3-pro-preview"]


@pytest.mark.parametrize("spec", HOSTED)
@pytest.mark.parametrize(
    ("task", "profile", "expected"),
    [
        (ModelTask.CLASSIFY, {"reasoning_effort_levels": ["low", "high"]}, "low"),
        (ModelTask.WRITE_CHECK, {"reasoning_effort_levels": ["low", "high"]}, "high"),
        # The model does not take the task's level, or no level is known for it.
        (ModelTask.EXPLAIN, {"reasoning_effort_levels": ["low", "high"]}, None),
        (ModelTask.EXPLAIN, {"reasoning_output": True}, None),
        (ModelTask.EXPLAIN, None, None),
        # A conversation has no task default: the user picks its effort.
        (ModelTask.CHAT, {"reasoning_effort_levels": ["low", "medium", "high"]}, None),
    ],
)
def test_effort_is_sent_only_when_the_model_lists_it(spec, task, profile, expected):
    """The profile is given here, as LangChain's releases change what they know of a model."""
    model = create_model(spec)
    model.profile = profile
    assert effort_settings(spec, model, task) == (
        {"reasoning_effort": expected} if expected else {}
    )


@pytest.mark.parametrize("spec", HOSTED)
def test_langchain_lists_the_effort_levels_of_a_model(spec):
    """Under the name read here. If it is renamed, no effort is sent and nothing else tells."""
    assert {"low", "high"} <= set(create_model(spec).profile["reasoning_effort_levels"])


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


def test_a_conversation_asks_for_a_summary_of_the_thinking_only_where_no_call_can_fail(monkeypatch):
    message = [HumanMessage("Hi")]

    def settings(spec, effort=None):
        model = create_model(spec)
        return model, conversation_settings(spec, model, effort)

    for effort in (None, "low"):
        model, bound = settings("anthropic:claude-opus-5-5", effort)
        sent = model._get_request_payload(message, **bound)
        assert sent["thinking"] == {"type": "adaptive", "display": "summarized"}
        assert sent.get("output_config") == ({"effort": "low"} if effort else None)

    model, bound = settings("google_genai:gemini-3-pro-preview", "low")
    thinking = model._prepare_request(message, **bound)["config"].thinking_config
    assert (thinking.include_thoughts, thinking.thinking_level.value) == (True, "LOW")

    # OpenAI may refuse the call, so an administrator turns it on.
    assert settings("openai:gpt-5", "low")[1] == {"reasoning_effort": "low"}
    monkeypatch.setenv("OPENAI_REASONING_SUMMARY", "true")
    model, bound = settings("openai:gpt-5", "low")
    sent = model._get_request_payload(message, **bound)
    assert sent["reasoning"] == {"effort": "low", "summary": "auto"}
    assert "reasoning_effort" not in sent
    assert settings("openai:gpt-5")[1] == {"reasoning": {"summary": "auto"}}

    # A model without effort levels, and another server, are asked for nothing.
    assert settings("openai:gpt-4.1")[1] == {}
    assert settings("openai_compatible:qwen3:8b")[1] == {}
