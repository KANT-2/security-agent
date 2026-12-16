from pydantic import BaseModel


class NewConversation(BaseModel):
    """The id of a conversation the server made. Send its first message with it."""

    id: str
