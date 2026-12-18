from collections.abc import Mapping
from pathlib import Path

from agent.assistant.guide import Guide

# The guides deployed with the code, at the top of the repository like migrations/ (#113).
GUIDES = Path(__file__).resolve().parents[3] / "skills"


class GuideBook:
    """The guides to using this product that the assistant may read (#113).

    They come only from the repository, so they are text the team wrote and reviewed. Text from
    servers, vulnerability data or users never becomes a guide (SEC-06). A guide explains how
    administrators do something; it gives the model no new power (SRV-04, AGT-04).
    """

    def __init__(self, guides: list[Guide]) -> None:
        self._guides: dict[str, Guide] = {}
        for guide in guides:
            if guide.name in self._guides:
                raise ValueError(f"Two guides are named {guide.name}")
            self._guides[guide.name] = guide

    @classmethod
    def load(cls, folder: Path = GUIDES) -> "GuideBook":
        """Read every <name>/SKILL.md in `folder`, in the order of their names."""
        return cls([Guide.read(path) for path in sorted(folder.glob("*/SKILL.md"))])

    def descriptions(self) -> Mapping[str, str]:
        """Each guide's name and description, for the system prompt. No body."""
        return {name: guide.description for name, guide in self._guides.items()}

    def get(self, name: str) -> Guide | None:
        """The guide of that name, or None. A name is never a path."""
        return self._guides.get(name)
