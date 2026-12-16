from enum import StrEnum


class RoundStop(StrEnum):
    """Why a classification round left vulnerabilities unasked (#66)."""

    # No model is set for classification, or it cannot be created, such as without its key.
    NO_MODEL = "no_model"
    # The model failed several times in a row with vulnerabilities still to ask, so they wait
    # for the next round.
    ERRORS_IN_A_ROW = "errors_in_a_row"
