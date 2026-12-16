from collections.abc import Awaitable, Callable, Sequence

from langchain.agents.middleware import SummarizationMiddleware
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AnyMessage


class CompactionMiddleware(SummarizationMiddleware):
    """Replaces the start of a long conversation with a summary before the model is called (#51).

    The library decides when and where to cut, and keeps tool calls with their results. The
    summary itself comes from `summarize`, which goes through our model checks. SystemPromptMiddleware
    then moves it from the messages into the <summary> section of the system prompt.

    The library deletes the summarized messages from the conversation state. Earlier checkpoints
    still hold them for the retention period of #46, so they are not stored again.
    """

    # Compact at this share of the model's input limit, or at this many tokens if the model
    # profile has no limit. Keep this many of the latest messages.
    fraction = 0.7
    tokens = 80_000
    keep_messages = 20

    def __init__(
        self, model: BaseChatModel, summarize: Callable[[Sequence[AnyMessage]], Awaitable[str]]
    ) -> None:
        limit = (model.profile or {}).get("max_input_tokens")
        super().__init__(
            model,
            trigger=("fraction", self.fraction) if limit else ("tokens", self.tokens),
            keep=("messages", self.keep_messages),
            summarizer=summarize,
        )
