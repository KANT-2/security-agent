from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Self
from xml.parsers import expat


@dataclass(frozen=True)
class XmlElement:
    """An element of an XML file, read as Tomcat reads its settings (CHK-01).

    Names are as written, with their prefix. What an element holds is never shown, as it may be a
    password (CHK-06).
    """

    name: str
    attributes: Mapping[str, str] = field(default_factory=dict, repr=False)
    children: list[Self] = field(default_factory=list, repr=False)
    pieces: list[str] = field(default_factory=list, repr=False)

    @classmethod
    def parse(cls, text: str) -> Self:
        """The outermost element of a file.

        Nothing outside the file is read. A file that defines entities is refused, as they may
        bring in another file or grow without end (SEC-06). A document type that only names its
        definition, as in old web.xml files, is passed over. Raises ValueError, never with text of
        the file.
        """
        top = cls("")
        inside = [top]

        def start(name: str, attributes: dict[str, str]) -> None:
            element = cls(name, attributes)
            inside[-1].children.append(element)
            inside.append(element)

        def document_type(_name: str, _system: str, _public: str, defines: int) -> None:
            if defines:
                raise ValueError

        def skipped(_name: str, _parameter: int) -> None:
            raise ValueError

        parser = expat.ParserCreate()
        parser.StartElementHandler = start
        parser.EndElementHandler = lambda _name: inside.pop()
        parser.CharacterDataHandler = lambda data: inside[-1].pieces.append(data)
        parser.StartDoctypeDeclHandler = document_type
        parser.SkippedEntityHandler = skipped
        try:
            parser.Parse(text, True)
        except (expat.ExpatError, ValueError):
            raise ValueError("a settings file is not XML that can be read") from None
        return top.children[0]

    @property
    def text(self) -> str:
        """What stands in the element itself, without the elements inside it."""
        return "".join(self.pieces).strip()

    def find(self, *names: str) -> Iterator[Self]:
        """The elements below this one along the names, in the order of the file."""
        if not names:
            yield self
            return
        for child in self.children:
            if child.name == names[0]:
                yield from child.find(*names[1:])
