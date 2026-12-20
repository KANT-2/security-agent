from enum import StrEnum


class RoundStop(StrEnum):
    """Why a classification round left vulnerabilities unasked (#66)."""

    # No model is set for classification, or it cannot be created, such as without its key.
    NO_MODEL = "no_model"
    # The model failed several times in a row with vulnerabilities still to ask, so they wait
    # for the next round.
    ERRORS_IN_A_ROW = "errors_in_a_row"
    # The round asked as many as one round may (12/16 decision on #49). The rest wait for the
    # next round.
    LIMIT = "limit"
    # A prehook of the task stopped the run before the model was called, such as a token
    # budget (#78). Nothing was asked; the rest wait for the next round (proposal).
    STOPPED = "stopped"
