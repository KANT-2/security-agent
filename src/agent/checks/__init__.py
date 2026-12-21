"""Checks written by administrators or the model, their versions and activation.

A check is an expression over a snapshot and cannot reach a server (CHK-03, CHK-06). The model's
checks are verified with examples, saved as drafts and only take part in scheduled verdicts where an
administrator activated them, after seeing their verdict on a server (AGT-04, SRV-04).

The language is designed in docs/design/check-language.md. Its interpreter and the proofs about it
are written in Lean, in check-language/ at the top of the repository.
"""

from agent.checks.activation import Activation
from agent.checks.activation_state import ActivationState
from agent.checks.advisory_ids import advisory_ids
from agent.checks.author import Author
from agent.checks.check import Check
from agent.checks.check_error import CheckError
from agent.checks.check_example import CheckExample
from agent.checks.check_in_use import CheckInUse
from agent.checks.check_language import CheckLanguage
from agent.checks.check_store import CheckStore
from agent.checks.check_trial import CheckTrial
from agent.checks.interpreted_language import InterpretedLanguage
from agent.checks.interpreter import Interpreter
from agent.checks.unusual_character import UnusualCharacter
from agent.checks.waiting_draft import WaitingDraft

__all__ = [
    "Activation",
    "ActivationState",
    "Author",
    "Check",
    "CheckError",
    "CheckExample",
    "CheckInUse",
    "CheckLanguage",
    "CheckStore",
    "CheckTrial",
    "InterpretedLanguage",
    "Interpreter",
    "UnusualCharacter",
    "WaitingDraft",
    "advisory_ids",
]
