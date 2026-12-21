from fastapi import HTTPException


class PageError(HTTPException):
    """A request the web app itself refuses, with a `code` as the errors of the modules have, for
    the page to say it in its own words (WEB-01)."""

    def __init__(self, status_code: int, detail: str, *, code: str) -> None:
        super().__init__(status_code, detail)
        self.code = code
