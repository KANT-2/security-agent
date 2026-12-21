class UserError(Exception):
    """A user, a session or a preference was refused or not found.

    `code` names what happened, for the page to say it in its own words (WEB-01). Errors only
    the command line can meet have none.
    """

    def __init__(self, message: str, *, code: str = "") -> None:
        super().__init__(message)
        self.code = code
