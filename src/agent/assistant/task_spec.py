from dataclasses import dataclass

from pydantic import BaseModel

from agent.models import ModelTask

# The only tools a task may have (#78). They read the fact list or leave a draft and a proposal
# for an administrator to decide on, so a task cannot change what is checked (AGT-04).
TASK_TOOLS = frozenset({"list_facts", "write_check", "propose_fact"})

# How often one run may call the model (2026-12-21): enough to see the facts, write a check, correct
# what was rejected a few times and answer.
MOST_CALLS = 6


@dataclass(frozen=True)
class TaskSpec:
    """One kind of simple job for the model outside a conversation (#78).

    `instructions` say what to do, and go into the system prompt. The input of each run goes
    elsewhere, as data (SEC-06). `answer` is the shape of the answer, checked by code. `tools`
    are names from TASK_TOOLS; a task has none unless it names them. `most_calls` is how often one
    run may call the model, which a task with tools does again after each call of them.
    """

    task: ModelTask
    instructions: str
    answer: type[BaseModel]
    tools: tuple[str, ...] = ()
    most_calls: int = MOST_CALLS

    def __post_init__(self) -> None:
        if self.task is ModelTask.CHAT:
            raise ValueError("A conversation is not a task: use Assistant")
        if not self.instructions.strip():
            raise ValueError("A task needs instructions")
        if not (isinstance(self.answer, type) and issubclass(self.answer, BaseModel)):
            raise TypeError("The answer must be a pydantic model")
        if self.most_calls < 1:
            raise ValueError("A task calls the model at least once")
        if other := sorted(set(self.tools) - TASK_TOOLS):
            raise ValueError(f"A task cannot have the tools: {', '.join(other)}")
