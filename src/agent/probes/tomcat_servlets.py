from collections.abc import Mapping
from dataclasses import dataclass
from typing import Self

from agent.probes.tomcat_file import TomcatFile
from agent.probes.xml_element import XmlElement

# Tomcat's default servlet, and the WebDAV servlet, which takes a PUT with the same code.
FILE_SERVLETS = (
    "org.apache.catalina.servlets.DefaultServlet",
    "org.apache.catalina.servlets.WebdavServlet",
)
# What decides whether they take a partial PUT. Both are `true` where nothing is said.
SETTINGS = ("readonly", "allowPartialPut")


@dataclass(frozen=True)
class TomcatServlets:
    """What a web.xml says of the servlets that serve files, by the name of the servlet (CHK-01).

    Of each it keeps only SETTINGS and `class`, which is whether it is one of FILE_SERVLETS. A
    value is None if the file takes it from outside.
    """

    servlets: Mapping[str, Mapping[str, bool | None]]

    @classmethod
    def read(cls, file: TomcatFile) -> Self:
        """Read a web.xml or tomcat-web.xml, or nothing if there is none. Raises UnknownError."""
        if file.how == "missing":
            return cls({})
        top = file.xml()
        servlets: dict[str, Mapping[str, bool | None]] = {}
        for servlet in top.find("servlet") if top.name == "web-app" else ():
            said: dict[str, bool | None] = {}
            for each in servlet.find("servlet-class"):
                said["class"] = None if "${" in each.text else each.text in FILE_SERVLETS
            for each in servlet.find("init-param"):
                name, value = _text(each, "param-name"), _text(each, "param-value")
                # Tomcat keeps the first of two, and any word but `true` is false to it.
                if name in SETTINGS and name not in said:
                    said[name] = None if "${" in value else value.lower() == "true"
            # The last of two servlets with one name replaces the first.
            servlets[_text(servlet, "servlet-name")] = said
        return cls(servlets)

    def over(self, defaults: Self) -> Self:
        """What holds where `defaults` stand in for all that is not said here.

        As Tomcat does it (WebXml.mergeServlet): servlets of one name are one servlet, and each of
        its settings comes from the file that is asked first.
        """
        servlets = {**defaults.servlets, **self.servlets}
        for name, said in self.servlets.items():
            servlets[name] = {**defaults.servlets.get(name, {}), **said}
        return type(self)(servlets)

    def partial_put_writes(self) -> bool | None:
        """Whether one of them takes writes and partial PUTs. None if that cannot be told."""
        found = [_writes(said) for said in self.servlets.values()]
        if True in found:
            return True
        return None if None in found else False


def _writes(said: Mapping[str, bool | None]) -> bool | None:
    readonly = said.get("readonly", True)
    needed = (
        said.get("class", False),
        None if readonly is None else not readonly,
        said.get("allowPartialPut", True),
    )
    if False in needed:
        return False
    return None if None in needed else True


def _text(element: XmlElement, name: str) -> str:
    return "".join(each.text for each in element.find(name))
