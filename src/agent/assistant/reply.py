from dataclasses import dataclass


@dataclass(frozen=True)
class Reply:
    """An answer, or a request the administrator has to decide on before `Assistant.resume`.

    `approval_request` has the keys check, source and server.
    """

    text: str = ""
    approval_request: dict[str, str] | None = None
