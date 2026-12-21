class CheckError(Exception):
    """The check does not exist, is invalid, or cannot run.

    `code` names what happened, for the page to say it in its own words (WEB-01). Errors only
    the command line can meet have none.
    """

    def __init__(self, message: str, *, code: str = "") -> None:
        super().__init__(message)
        self.code = code
