from dataclasses import dataclass


@dataclass(frozen=True)
class ModelOption:
    """A model offered to the user: its ID at the provider and its name.

    What the model can do, such as its reasoning effort levels, comes from its LangChain profile.
    Words about it, such as what it is good for, belong to the screen's language files.
    """

    id: str
    name: str
