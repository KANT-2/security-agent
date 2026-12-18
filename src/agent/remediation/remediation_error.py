class RemediationError(Exception):
    """A vulnerability or server that a remediation lookup cannot answer for (#62).

    Its own type, so a bug's KeyError or IndexError is never shown as a refusal.
    """
