from dataclasses import replace

import psycopg

from agent.access import KERNEL_SETTING, SERVICE_NAME, commands
from agent.probes.bind_probe import BIND_KEYS
from agent.probes.fact_error import FactError
from agent.probes.fact_spec import FactSpec
from agent.probes.fact_type import FactType
from agent.probes.file_probe import FILE_ATTRIBUTES, FILE_KINDS
from agent.probes.http_probe import HEADER, HEADER_SHAPES, HTTP_SUBJECT, SECRET_HEADERS
from agent.probes.kernel_probe import KERNEL_KEYS
from agent.probes.nginx_probe import NGINX_KEYS
from agent.probes.registry import get_probe
from agent.probes.samba_probe import SAMBA_KEYS, SCHANNEL
from agent.probes.service_probe import ALL_RUNNING, SERVICE_STATES
from agent.probes.sshd_probe import SSHD_KEY, SSHD_SHAPES
from agent.probes.tcp_probe import PORT, TCP_STATES
from agent.probes.tomcat_probe import TOMCAT_KEYS
from agent.storage import Database

COLUMNS = "name, probe, subject, type, key, choices, many, reason, root"
# Entries written with a parser, before settings had probes of their programs, are never read:
# they asked for the contents of a file. Their names stay taken (migration 0031).
READABLE = "parser = ''"


class FactCatalog:
    """The facts collected from every server, and those the model proposed (CHK-06).

    Only administrators add, accept or reject entries. A name keeps its meaning for good: it is
    never given to another entry, even after removal, so stored snapshots are judged the same way
    later (CHK-06). Which facts the catalog starts with is undecided (CHK-06).

    `actor` is the administrator who added or decided, or None from the command line, where who
    ran it cannot be told.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def all(self) -> list[FactSpec]:
        """Return the accepted facts, ordered by name. Proposals are not included."""
        return self._with_state("accepted")

    def get(self, name: str) -> FactSpec:
        """Return an accepted fact. Raises FactError if there is none by that name."""
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {COLUMNS} FROM facts WHERE name = %s AND state = 'accepted' AND {READABLE}",
                (name,),
            ).fetchone()
        if row is None:
            raise FactError(f"There is no fact {name!r} in the catalog", code="fact_missing")
        return _spec(row)

    def add(self, spec: FactSpec, *, actor: int | None = None) -> None:
        """Add a fact written by an administrator. Raises FactError if it is invalid or taken.

        Invalid means: an unknown probe, TEXT without a reason, CHOICE without choices, a key
        other than an attribute on a secret file (`FactSpec.secret`), a name that was ever
        used, an attribute of a file or a state of a service of another shape than the probe
        reads, or an entry not read as root that only root can read.
        """
        _validate(spec)
        _validate_root(spec)
        self._insert(spec, "accepted", actor)

    def propose(self, spec: FactSpec) -> None:
        """Keep a fact proposed by the model until an administrator decides on it.

        It is not collected before it is accepted. Raises FactError on the same grounds as `add`,
        but for root: a proposal that asks for it is refused, as only `accept` grants that.
        """
        _validate(spec)
        if spec.root:
            raise FactError("A proposal cannot ask for root: an administrator decides that")
        self._insert(spec, "proposed", None)

    def proposals(self) -> list[FactSpec]:
        """Return the facts waiting for a decision, ordered by name."""
        return self._with_state("proposed")

    def accept(self, name: str, *, root: bool = False, actor: int | None = None) -> None:
        """Move a proposal into the catalog, reading it as root if `root` (SRV-05).

        Raises FactError if there is no such proposal, or if only root can read it and `root` is
        not set: it would never be read, and an accepted entry cannot be changed.
        """
        for spec in self.proposals():
            if spec.name == name:
                _validate_root(replace(spec, root=root))
        self._decide(name, "accepted", root, actor)

    def reject(self, name: str, *, actor: int | None = None) -> None:
        """Drop a proposal. Raises FactError if there is no such proposal.

        The name stays taken, so it is never given to another entry.
        """
        self._decide(name, "rejected", False, actor)

    def _with_state(self, state: str) -> list[FactSpec]:
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"SELECT {COLUMNS} FROM facts WHERE state = %s AND {READABLE} ORDER BY name",
                (state,),
            ).fetchall()
        return [_spec(row) for row in rows]

    def _insert(self, spec: FactSpec, state: str, actor: int | None) -> None:
        decided = state == "accepted"
        with self.database.transaction() as connection:
            try:
                connection.execute(
                    f"INSERT INTO facts ({COLUMNS}, state, created_by, decided_at, decided_by)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,"
                    " CASE WHEN %s THEN now() END, %s)",
                    (
                        spec.name,
                        spec.probe,
                        spec.subject,
                        spec.type.value,
                        spec.key,
                        list(spec.choices),
                        spec.many,
                        spec.reason,
                        spec.root,
                        state,
                        actor,
                        decided,
                        actor if decided else None,
                    ),
                )
            except psycopg.errors.UniqueViolation:
                raise FactError(f"The name {spec.name!r} was already used") from None
            except psycopg.errors.CheckViolation:
                raise FactError(
                    "A fact name is lowercase words of letters, digits and underscores joined by"
                    " dots, up to 64 characters"
                ) from None

    def _decide(self, name: str, state: str, root: bool, actor: int | None) -> None:
        with self.database.transaction() as connection:
            row = connection.execute(
                "UPDATE facts SET state = %s, root = %s, decided_at = now(), decided_by = %s"
                f" WHERE name = %s AND state = 'proposed' AND {READABLE} RETURNING name",
                (state, root, actor, name),
            ).fetchone()
        if row is None:
            raise FactError(f"There is no proposal {name!r}")


def _validate(spec: FactSpec) -> None:
    try:
        get_probe(spec.probe)
    except ValueError as error:
        raise FactError(str(error)) from None
    if spec.type is FactType.TEXT and not spec.reason.strip():
        raise FactError("A TEXT fact needs a reason: prefer a type checks can compare")
    if spec.type is FactType.CHOICE and not spec.choices:
        raise FactError("A CHOICE fact needs its choices")
    if spec.secret and spec.key not in FILE_ATTRIBUTES:
        raise FactError(
            f"{spec.subject} may hold secrets: only its {', '.join(FILE_ATTRIBUTES)} can be read"
        )
    if spec.probe == "file":
        _validate_shape(spec, FILE_ATTRIBUTES, "a file attribute")
        if not spec.subject.startswith("/"):
            raise FactError("A file is named by its absolute path")
        if not commands.SUDO_PATH.fullmatch(spec.subject):
            # Its sudo rule names the path as it is, for when it is read as root (SRV-05).
            raise FactError("A file path is letters, digits and . _ + - / only")
        if not set(spec.choices) <= set(FILE_KINDS):
            raise FactError(f"The kinds of file are {', '.join(FILE_KINDS)}")
    if spec.probe == "service" and spec.key == ALL_RUNNING:
        if spec.subject or spec.type is not FactType.TEXT or not spec.many:
            raise FactError("The services that run are many texts, and name no service")
    elif spec.probe == "service":
        _validate_shape(spec, SERVICE_STATES, "a service state")
        if not SERVICE_NAME.fullmatch(spec.subject):
            raise FactError(f"{spec.subject!r} is not a service name")
    if spec.probe == "tcp":
        _validate_shape(spec, TCP_STATES, "a port")
        if not PORT.fullmatch(spec.subject) or int(spec.subject) > 65535:
            raise FactError("A TCP fact is named by its port alone: the address is the server's")
    if spec.probe == "http":
        _validate_http(spec)
    if spec.probe == "sshd":
        _validate_sshd(spec)
    if spec.probe == "kernel":
        _validate_kernel(spec)
    if spec.probe == "samba":
        _validate_program(spec, SAMBA_KEYS, "a Samba setting")
        if spec.choices and set(spec.choices) != set(SCHANNEL):
            raise FactError(f"The choices of server_schannel are {', '.join(SCHANNEL)}")
    if spec.probe == "nginx":
        _validate_program(spec, NGINX_KEYS, "an nginx setting")
    if spec.probe == "bind":
        _validate_program(spec, BIND_KEYS, "a BIND setting")
    if spec.probe == "tomcat":
        _validate_program(spec, TOMCAT_KEYS, "a Tomcat setting")


def _validate_root(spec: FactSpec) -> None:
    """An entry in the catalog that only root can read is marked root (SRV-05)."""
    if get_probe(spec.probe).root_only and not spec.root:
        raise FactError(
            f"{spec.name!r} can be read only as root: without --root it would never be read"
        )


def _validate_http(spec: FactSpec) -> None:
    """A scheme, port and path with no host, and the status or a header that holds no secret."""
    match = HTTP_SUBJECT.fullmatch(spec.subject)
    if match is None or int(match["port"]) > 65535:
        raise FactError(
            "An HTTP fact is named by scheme, port and path, such as https:443/status:"
            " the address is the server's"
        )
    if spec.key == "status":
        _validate_shape(spec, {"status": FactType.NUMBER}, "a response")
    elif not HEADER.fullmatch(spec.key) or spec.key.lower() in SECRET_HEADERS:
        raise FactError(f"{spec.key!r} is not a header that can be read")
    elif spec.type not in HEADER_SHAPES or spec.many:
        raise FactError("A header is read as its presence (boolean) or its value (text, version)")


def _validate_sshd(spec: FactSpec) -> None:
    """A setting as sshd -T names it, read from no file: sshd itself says where (CHK-01)."""
    if spec.subject:
        raise FactError("An sshd fact names its setting in the key alone, such as permitrootlogin")
    if not SSHD_KEY.fullmatch(spec.key):
        raise FactError(
            "An sshd setting is named as sshd -T names it: lowercase, such as maxauthtries"
        )
    if spec.type not in SSHD_SHAPES:
        raise FactError(f"An sshd setting is read as one of {', '.join(map(str, SSHD_SHAPES))}")


def _validate_kernel(spec: FactSpec) -> None:
    """A state the kernel probe reads. Only a setting has a subject, its name."""
    if spec.key not in KERNEL_KEYS:
        raise FactError(f"The key of a kernel fact is one of {', '.join(KERNEL_KEYS)}")
    kind, many = KERNEL_KEYS[spec.key]
    if (spec.type, spec.many) != (kind, many):
        raise FactError(f"The {spec.key} of a kernel is {'many' if many else 'one'} {kind}")
    if spec.key != "setting" and spec.subject:
        raise FactError(f"The {spec.key} of a kernel has no subject")
    if spec.key == "setting" and not KERNEL_SETTING.fullmatch(spec.subject):
        raise FactError("A kernel setting is named as sysctl names it, such as net.ipv4.tcp_sack")


def _validate_program(spec: FactSpec, shapes: dict[str, FactType], what: str) -> None:
    """A setting of a program, read from places the probe fixes: an entry names no file."""
    if spec.subject:
        raise FactError(f"The fact of {what} names it in the key alone")
    _validate_shape(spec, shapes, what)


def _validate_shape(spec: FactSpec, shapes: dict[str, FactType], what: str) -> None:
    """The key is one the probe reads, with the shape it reads (CHK-06)."""
    if spec.key not in shapes:
        raise FactError(f"The key of {what} is one of {', '.join(shapes)}")
    if spec.type is not shapes[spec.key] or spec.many:
        raise FactError(f"The {spec.key} of {what} is one {shapes[spec.key]} value")


def _spec(row: tuple) -> FactSpec:
    name, probe, subject, kind, key, choices, many, reason, root = row
    return FactSpec(name, probe, subject, FactType(kind), key, tuple(choices), many, reason, root)
