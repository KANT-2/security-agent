from dataclasses import dataclass, field

from agent.probes.xml_element import XmlElement
from agent.results import UnknownError, UnknownReason

SUBJECT = "Tomcat settings"

# Why a file has no text, by the word commands.tomcat_files has for it.
UNREAD = {
    "missing": (UnknownReason.NOT_COLLECTED, "a settings file is missing"),
    "denied": (UnknownReason.PERMISSION_DENIED, ""),
    "skipped": (UnknownReason.INCOMPLETE, "a settings file is too large or may hold keys"),
    "elsewhere": (UnknownReason.INCOMPLETE, "some settings may be in a place that is not read"),
}


@dataclass(frozen=True)
class TomcatFile:
    """A file of Tomcat's settings, and how reading it went: `read` or a word of UNREAD (CHK-01).

    The text may hold passwords. It is never shown and must not leave the probe (CHK-06).
    """

    how: str
    text: str = field(default="", repr=False)

    def xml(self) -> XmlElement:
        """Its outermost element. Raises UnknownError, never with text of the file."""
        if self.how in UNREAD:
            raise self.unread()
        try:
            return XmlElement.parse(self.text)
        except ValueError as error:
            # Written here, never text of the file.
            raise UnknownError(SUBJECT, UnknownReason.COLLECTION_FAILED, str(error)) from None

    def unread(self) -> UnknownError:
        """Why there is no text."""
        return UnknownError(SUBJECT, *UNREAD[self.how])
