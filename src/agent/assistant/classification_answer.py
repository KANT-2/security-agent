from pydantic import BaseModel, Field

from agent.assistant.triage import Triage


# The shape of the answer, offered to the model as a tool it calls to answer (#66). Calling it
# does nothing and gives the model no capability, so it is not one of the tools in AGT-05.
# Its docstring and field descriptions are sent to the model, so notes go here instead.
class ClassificationAnswer(BaseModel):
    """Give your answer for the vulnerability."""

    triage: Triage = Field(description="One of the three answers.")
    reason: str | None = Field(default=None, description="One sentence on why, if you give one.")
