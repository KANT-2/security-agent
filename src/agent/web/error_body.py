from typing import Any


def error_body(detail: str, code: str = "") -> dict[str, Any]:
    """What the page is told of an error, in an answer or in an `error` event (WEB-01).

    `detail` is in English. `code` names what happened, and the page has its own words for each
    code (`errors.codes` in frontend/src/i18n/ko.json); without one it shows `detail`.
    """
    return {"detail": detail, "code": code} if code else {"detail": detail}
