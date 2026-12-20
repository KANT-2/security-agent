from uuid import uuid4

from agent.assistant.conversation_store import ConversationStore
from agent.assistant.logged_conversation import LoggedConversation
from agent.assistant.logged_message import LoggedMessage
from agent.assistant.message_role import MessageRole
from agent.assistant.posted_result import PostedResult


class MainConversations:
    """Every user's main conversation, where scheduled jobs post their results (WEB-02).

    Like the dot of a chat app, a user has one conversation with the agent that it writes in
    first. Results are stored as its messages; the model reads them with the user's next message
    there (`undelivered`), and the screen shows them where the model read them. A user's other
    conversations get no results.
    """

    def __init__(self, store: ConversationStore) -> None:
        self._store = store

    def of(self, user_id: int) -> LoggedConversation:
        """The user's main conversation, started if there is none yet."""
        return self._store.main(user_id, uuid4().hex)

    def threads(self) -> set[str]:
        return self._store.main_threads()

    def post(self, user_id: int, result: PostedResult, spec: str | None = None) -> LoggedMessage:
        """Post a result in the user's main conversation. `spec` is the model of its summary."""
        provider, _, model = spec.partition(":") if spec else (None, "", None)
        return self._store.add_message(
            self.of(user_id).id,
            MessageRole.RESULT,
            result.to_json(),
            provider=provider,
            model=model or None,
        )

    def results(self, conversation: LoggedConversation) -> list[LoggedMessage]:
        return self._store.results(conversation.id)

    def latest(self, conversation: LoggedConversation) -> int | None:
        return self._store.latest_result(conversation.id)

    def undelivered(self, user_id: int, thread_id: str) -> list[tuple[int, PostedResult]]:
        """Take the results the model has not read, if `thread_id` is the user's main conversation.

        They are noted as read when taken: the caller gives them to the model with the user's
        message. In any other conversation there are none.
        """
        conversation = self._store.get(thread_id)
        if conversation is None or not conversation.main or conversation.user_id != user_id:
            return []
        delivered = conversation.delivered_result_id or 0
        taken = [
            (message.id, PostedResult.from_json(message.content))
            for message in self._store.results(conversation.id)
            if message.id > delivered
        ]
        if taken:
            self._store.delivered(conversation.id, taken[-1][0])
        return taken
