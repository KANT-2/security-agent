class NoRecipientError(ValueError):
    """Nobody would hear of a scheduled scan's results: no channel, and nobody to post to (OPS-01).

    The scan does not run, so what it would find is told once someone can hear of it.
    """
