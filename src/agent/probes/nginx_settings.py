from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Self

from agent.access import commands
from agent.probes.nginx_directive import NginxDirective
from agent.probes.nginx_files import NginxFiles

# What nginx uses where the settings say nothing (ngx_http_v2_module.c), in every version.
DEFAULT_STREAMS = 128

# The most files included one from another, the most includes, and the most directives of all of
# them (SEC-06).
MOST_INCLUDED = 20
MOST_INCLUDES = 5_000
MOST_DIRECTIVES = 200_000


@dataclass(frozen=True)
class _Inherited:
    """What a block takes from those around it, unless it says otherwise."""

    http2: bool = False
    streams: int = DEFAULT_STREAMS
    split_path: bool = False
    path_info: bool = False


@dataclass
class NginxSettings:
    """What nginx uses on a server, worked out from its files as nginx does it (CHK-01).

    Only what facts are about is kept, so no text of a file is in it. `complete` is False if an
    included file could not be read: what was found is there all the same, but more may be.
    """

    mp4: bool = False
    http2: bool = False
    http2_max_concurrent_streams: int = DEFAULT_STREAMS
    php_unchecked_path_info: bool = False
    complete: bool = True

    @classmethod
    def work_out(cls, files: NginxFiles) -> Self:
        """Read them from the files. Raises ValueError, without their text, if nginx would not
        take them, or if they have no http block."""
        found = cls()
        walk = _Walk(files, found)
        main = files.texts.get(commands.NGINX_CONF)
        if main is None:
            raise ValueError("nginx.conf could not be read")
        http = [each for each in walk.open(NginxDirective.parse(main)) if each.name == "http"]
        if len(http) != 1:
            if found.complete:
                raise ValueError("there is not one http block")
            return found
        # What is outside the http block says nothing about it, read or not.
        found.complete = True
        walk.http(http[0])
        return found


class _Walk:
    """Goes through the blocks and notes what they use."""

    def __init__(self, files: NginxFiles, found: NginxSettings) -> None:
        self.files = files
        self.found = found
        self.directives = 0
        self.includes = 0
        self.parsed: dict[str, tuple[NginxDirective, ...]] = {}
        self.streams: list[int] = []

    def open(
        self, directives: Iterable[NginxDirective], depth: int = 0
    ) -> Iterator[NginxDirective]:
        """The directives, with those of included files in the place of each include."""
        for each in directives:
            self.directives += 1
            if self.directives > MOST_DIRECTIVES:
                raise ValueError("too many directives")
            if each.name != "include" or each.block is not None:
                yield each
                continue
            if len(each.arguments) != 1 or depth >= MOST_INCLUDED:
                raise ValueError("an include nginx would not take")
            self.includes += 1
            if self.includes > MOST_INCLUDES:
                raise ValueError("too many includes")
            texts, all_of_them = self.files.included(each.arguments[0])
            if not all_of_them:
                self.found.complete = False
            for text in texts:
                yield from self.open(self._parse(text), depth + 1)

    def _parse(self, text: str) -> tuple[NginxDirective, ...]:
        # The same files are included by many locations: each is read once.
        if text not in self.parsed:
            self.parsed[text] = NginxDirective.parse(text)
        return self.parsed[text]

    def http(self, block: NginxDirective) -> None:
        held = list(self.open(block.block or ()))
        around = _within(_Inherited(), held)
        servers = [each for each in held if each.name == "server" and each.block is not None]
        for server in servers:
            self._server(server, around)
        self.found.http2_max_concurrent_streams = max(self.streams, default=around.streams)

    def _server(self, server: NginxDirective, around: _Inherited) -> None:
        held = list(self.open(server.block or ()))
        here = _within(around, held)
        self.streams.append(here.streams)
        # `listen ... http2` before 1.25.1, and still taken; `http2 on` since.
        if here.http2 or any(e.name == "listen" and "http2" in e.arguments[1:] for e in held):
            self.found.http2 = True
        # An `if` of the server itself is looked at before any location is chosen.
        self._locations(held, here, any(_refuses(each) for each in held))

    def _locations(
        self, held: list[NginxDirective], around: _Inherited, checked: bool = False
    ) -> None:
        for each in held:
            if each.name == "location" and each.block is not None:
                self._location(list(self.open(each.block)), around, checked)

    def _location(self, held: list[NginxDirective], around: _Inherited, by_server: bool) -> None:
        here = _within(around, held)
        # A location that looks whether the file is there does not hand PHP-FPM another path.
        # nginx takes try_files from no block around, so each location is looked at by itself.
        checked = by_server or any(each.name == "try_files" or _refuses(each) for each in held)
        for each in held:
            if each.name == "mp4":
                self.found.mp4 = True
            if each.name == "fastcgi_pass" and here.split_path and here.path_info and not checked:
                self.found.php_unchecked_path_info = True
            if each.name in ("if", "limit_except") and each.block is not None:
                self._location(list(self.open(each.block)), here, checked)
        self._locations(held, here, by_server)


def _within(around: _Inherited, held: list[NginxDirective]) -> _Inherited:
    """What holds in a block with these directives."""
    here = around
    parameters = []
    for each in held:
        if each.block is not None:
            continue
        match each.name, each.arguments:
            case "http2", (value,):
                if value.lower() not in ("on", "off"):
                    raise ValueError("http2 is neither on nor off")
                here = replace(here, http2=value.lower() == "on")
            case "http2_max_concurrent_streams", (value,):
                if not (value.isascii() and value.isdigit() and len(value) <= 18):
                    raise ValueError("http2_max_concurrent_streams is not a number")
                here = replace(here, streams=int(value))
            case "fastcgi_split_path_info", _:
                here = replace(here, split_path=True)
            case "fastcgi_param", (name, value, *_):
                parameters.append((name, value))
    if parameters:
        # A block that sets any fastcgi_param takes none from around it.
        given = any(name == "PATH_INFO" and value for name, value in parameters)
        here = replace(here, path_info=given)
    return here


def _refuses(each: NginxDirective) -> bool:
    """Whether it is an `if` that turns a request for no file away."""
    if each.name != "if" or each.block is None:
        return False
    condition = " ".join(each.arguments).replace(" ", "")
    return condition.startswith(("(!-f", "(!-e")) and any(
        inner.name in ("return", "rewrite") for inner in each.block
    )
