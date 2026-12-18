import re
from dataclasses import dataclass
from pathlib import Path

# A guide's name: what read_guide takes and the name of its folder.
_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


@dataclass(frozen=True, slots=True)
class Guide:
    """One guide to using this product, read from a SKILL.md in the repository (#113).

    The file starts with a front matter of `name` and `description`, each on one line, between
    two `---` lines; the body follows. Only the name and the description go into the system
    prompt; the body reaches the model only when read_guide reads it.
    """

    name: str
    description: str
    body: str

    @classmethod
    def read(cls, path: Path) -> "Guide":
        """Read `path`, a SKILL.md whose folder has the guide's name. Raises ValueError."""
        text = path.read_text("utf-8")
        start, _, rest = text.partition("---\n")
        header, found, body = rest.partition("\n---\n")
        if start or not found:
            raise ValueError(f"{path} does not start with a front matter between --- lines")
        fields: dict[str, str] = {}
        for line in header.splitlines():
            key, colon, value = line.partition(":")
            if not colon or key.strip() in fields:
                raise ValueError(f"{path} has a front matter line that is not one field")
            fields[key.strip()] = value.strip()
        if sorted(fields) != ["description", "name"]:
            raise ValueError(f"{path} must have exactly a name and a description")
        name, description = fields["name"], fields["description"]
        if not _NAME.fullmatch(name) or name != path.parent.name:
            raise ValueError(f"{path} must be named after its folder, in lower case and hyphens")
        if not description or not body.strip():
            raise ValueError(f"{path} needs a description and a body")
        return cls(name, description, body.strip() + "\n")
