class ConversationBusyError(Exception):
    """A turn of this conversation is still running. Two turns at once would mix its history."""
