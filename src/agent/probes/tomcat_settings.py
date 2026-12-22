import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Self

from agent.access import SshSession, commands
from agent.probes.tomcat_file import SUBJECT, UNREAD, TomcatFile
from agent.probes.tomcat_servlets import TomcatServlets
from agent.probes.xml_element import XmlElement
from agent.results import UnknownError, UnknownReason

# What a file is of, by the word commands.tomcat_files has for it.
KINDS = ("server.xml", "web.xml", "app", "tomcat", "apps")
# What the `protocol` of a connector may be, in Tomcat 8.5 to 11.
AJP = re.compile(r"AJP/1\.3|org\.apache\.coyote\.ajp\.\w+")
HTTP = re.compile(r"HTTP/1\.1|org\.apache\.coyote\.http11\.\w+")
# An app in the folder of the apps, unpacked.
APP_FOLDER = re.compile(r"(?!\.)[^/\\$]+(?<!\.war)")


@dataclass(frozen=True)
class TomcatSettings:
    """The settings files of one Tomcat, and what it uses by them (CHK-01).

    `files` has those of each of KINDS. A Tomcat has many connectors and apps, so each method tells
    a list: an answer for each of them, or why there is none.
    """

    name: str
    files: Mapping[str, list[TomcatFile]] = field(repr=False)

    @classmethod
    async def read(cls, session: SshSession) -> list[Self]:
        """Read those of every Tomcat on the server. Raises UnknownError if there are none."""
        result = await session.run(commands.tomcat_files())
        if result.exit_code != 0:
            raise _unknown(UnknownReason.COLLECTION_FAILED, "they were not read")
        return cls.parse(result.stdout)

    @classmethod
    def parse(cls, output: str) -> list[Self]:
        """Read the output of commands.tomcat_files. Raises UnknownError if it is not that."""
        before, *parts = output.split("\x1e")
        found: dict[str, dict[str, list[TomcatFile]]] = {}
        expected = not before
        for part in parts:
            head, _, text = part.partition("\n")
            name, kind, how = (*head.split("\t"), "", "")[:3]
            expected &= kind in KINDS and (how == "read" or how in UNREAD)
            files = found.setdefault(name, {each: [] for each in KINDS})
            files.setdefault(kind, []).append(TomcatFile(how, text))
        for files in found.values():
            expected &= bool(files["server.xml"] and files["web.xml"])
            expected &= len(files["app"]) == len(files["tomcat"])
            expected &= all(file.how != "read" for file in files["apps"])
        if not expected:
            raise _unknown(UnknownReason.COLLECTION_FAILED, "unexpected output")
        if not found:
            raise _unknown(UnknownReason.NOT_COLLECTED, "there are no Tomcat settings")
        return [cls(name, files) for name, files in found.items()]

    def ajp_without_secret(self) -> list[bool | UnknownError]:
        """Whether each connector takes AJP and names no secret."""
        try:
            connectors = list(self._server().find("Service", "Connector"))
        except UnknownError as error:
            return [error]
        return [_without_secret(connector.attributes) for connector in connectors]

    def partial_put_writes(self) -> list[bool | UnknownError]:
        """Whether a servlet that serves files takes writes and partial PUTs, by the web.xml that
        all apps share and then in each app."""
        try:
            shared = TomcatServlets.read(self.files["web.xml"][0])
        except UnknownError as error:
            return [error]
        answers = [_told(shared.partial_put_writes())]
        for own, tomcats in zip(self.files["app"], self.files["tomcat"], strict=True):
            try:
                servlets = TomcatServlets.read(own).over(TomcatServlets.read(tomcats))
            except UnknownError as error:
                answers.append(error)
            else:
                answers.append(_told(servlets.over(shared).partial_put_writes()))
        answers += [file.unread() for file in self.files["apps"]]
        try:
            if self._apps_elsewhere():
                answers.append(TomcatFile("elsewhere").unread())
        except UnknownError as error:
            answers.append(error)
        return answers

    def _server(self) -> XmlElement:
        server = self.files["server.xml"][0].xml()
        if server.name != "Server":
            raise _unknown(UnknownReason.COLLECTION_FAILED, "server.xml is not one of Tomcat")
        return server

    def _apps_elsewhere(self) -> bool:
        """Whether server.xml takes an app, or settings of one, from a place that is not read."""
        places = {place.replace("NAME", self.name) for place in commands.TOMCAT_APPS}
        places |= {"webapps", f"/usr/share/{self.name}/webapps"}
        for host in self._server().find("Service", "Engine", "Host"):
            if "xmlBase" in host.attributes:
                return True
            if host.attributes.get("appBase", "webapps").rstrip("/") not in places:
                return True
            for context in host.find("Context"):
                if {"altDDName", "defaultWebXml"} & context.attributes.keys():
                    return True
                if not APP_FOLDER.fullmatch(context.attributes.get("docBase", "app")):
                    return True
        return False


def _without_secret(connector: Mapping[str, str]) -> bool | UnknownError:
    protocol = connector.get("protocol", "HTTP/1.1")
    if HTTP.fullmatch(protocol):
        return False
    if not AJP.fullmatch(protocol):
        return _unknown(UnknownReason.INCOMPLETE, "the protocol of a connector cannot be told")
    # Tomcat up to 9.0.30 calls it `requiredSecret`.
    secrets = [connector[name] for name in ("secret", "requiredSecret") if connector.get(name)]
    if not secrets:
        return True
    return _told(None if all("${" in secret for secret in secrets) else False)


def _told(answer: bool | None) -> bool | UnknownError:
    if answer is None:
        return _unknown(UnknownReason.INCOMPLETE, "a setting takes its value from another place")
    return answer


def _unknown(reason: UnknownReason, detail: str) -> UnknownError:
    # The settings are never repeated: they may hold passwords (CHK-06).
    return UnknownError(SUBJECT, reason, detail)
