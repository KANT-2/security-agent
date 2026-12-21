from enum import StrEnum


class CheckWritingOutcome(StrEnum):
    """What came of one run of the model that was to write a check (AGT-05)."""

    # A draft was saved.
    WRITTEN = "written"
    # The catalog has no fact that tells. It is asked again once one it proposed is accepted.
    FACTS_MISSING = "facts_missing"
    # No fact about the server could tell, so there is nothing to write.
    CANNOT_TELL = "cannot_tell"
    # The model ended without a check that passes, or with an answer that is not one.
    INVALID = "invalid"
    # The provider refused. No other model is asked (MDL-04).
    REFUSAL = "refusal"
    # The call failed.
    ERROR = "error"
