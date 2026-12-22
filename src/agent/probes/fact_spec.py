import posixpath
from dataclasses import dataclass
from fnmatch import fnmatchcase

from agent.access import SECRET_PATHS
from agent.probes.fact_type import FactType

Value = bool | int | str | tuple[bool | int | str, ...]


@dataclass(frozen=True)
class FactSpec:
    """One entry of the fact catalog: what to read from every server, and how (CHK-06).

    - `name`: how checks refer to the fact, such as sshd.password_authentication.
    - `probe`, `subject`: the probe that reads it, and from where (a path, a service, a port or an
      HTTP path).
    - `key`: the attribute, state or setting to keep. No entry reads the contents of a file: a
      program's settings have a probe of that program (2026-12-21).
    - `type`, `choices`, `many`: the shape of the value. TEXT needs a `reason`.
    - `root`: it is read as root, through a sudo rule (SRV-05). Only an administrator sets it.

    Only administrators write entries. The model may propose one for an administrator to accept.
    """

    name: str
    probe: str
    subject: str
    type: FactType
    key: str = ""
    choices: tuple[str, ...] = ()
    many: bool = False
    reason: str = ""
    root: bool = False

    @property
    def octal(self) -> bool:
        """Whether values are permission bits, which people read in octal: 0o640 for 416.

        A file's mode is kept as the number of its bits, so checks compare bits (2026-12-19).
        """
        file_mode = self.probe == "file" and self.key == "mode"
        return file_mode and self.type is FactType.NUMBER

    @property
    def secret(self) -> bool:
        """Whether the subject is a file that may hold secrets, judged by its path alone.

        Whoever wrote the entry cannot change this. The probe judges the resolved path again on
        the server, so a link to a secret file is secret too.
        """
        # normpath keeps two leading slashes, which still name the same file on Linux.
        path = posixpath.normpath("/" + self.subject.lstrip("/"))
        return self.probe == "file" and any(fnmatchcase(path, p) for p in SECRET_PATHS)

    def accepts(self, value: Value) -> bool:
        """Whether a value has the shape this entry promises."""
        if self.many:
            return isinstance(value, tuple) and all(self._accepts_one(item) for item in value)
        return self._accepts_one(value)

    def _accepts_one(self, value: object) -> bool:
        match self.type:
            case FactType.BOOLEAN:
                return isinstance(value, bool)
            case FactType.NUMBER:
                return isinstance(value, int) and not isinstance(value, bool)
            case FactType.CHOICE:
                return isinstance(value, str) and value in self.choices
            case FactType.VERSION | FactType.TEXT:
                return isinstance(value, str)
