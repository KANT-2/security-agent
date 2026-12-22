class RemediationError(Exception):
    """A vulnerability or server that a remediation lookup cannot answer for (#62).

    Its own type, so a bug's KeyError or IndexError is never shown as a refusal. `code` names what
    happened, for the page to say it in its own words (WEB-01); only errors it can meet have one.
    """

    def __init__(self, message: str, *, code: str = "") -> None:
        super().__init__(message)
        self.code = code
