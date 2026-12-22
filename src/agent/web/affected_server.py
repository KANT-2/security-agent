from pydantic import BaseModel


class AffectedServer(BaseModel):
    """Another server that has the same vulnerability unresolved (#209).

    `packages` are its packages with their versions. One an administrator suppressed stays listed
    (AGT-04).
    """

    server: str
    packages: list[str]
    fixable: bool
    suppressed: bool
