import psycopg
import pytest

from agent.probes import FactCatalog, FactError, FactSpec, FactType
from agent.users import UserStore

PORT = FactSpec("sshd.port", "file", "/etc/ssh/sshd_config", FactType.NUMBER, "Port", "sshd")


@pytest.fixture
def catalog(database, empty_database):
    return FactCatalog(database)


def test_proposal_is_not_collected_until_accepted(catalog):
    """all() leaves proposals out; accept() moves one in."""
    catalog.propose(PORT)
    assert catalog.all() == []
    assert catalog.proposals() == [PORT]
    with pytest.raises(FactError, match="There is no fact"):
        catalog.get("sshd.port")
    catalog.accept("sshd.port")
    assert catalog.all() == [PORT]
    assert catalog.get("sshd.port") == PORT
    assert catalog.proposals() == []


def test_entry_reads_back_as_written(database, catalog):
    spec = FactSpec(
        "nginx.protocols",
        "file",
        "/etc/nginx/nginx.conf",
        FactType.CHOICE,
        "ssl_protocols",
        "nginx",
        ("TLSv1.2", "TLSv1.3"),
        many=True,
        root=True,
    )
    catalog.add(spec)
    assert FactCatalog(database).get("nginx.protocols") == spec


@pytest.mark.parametrize(
    ("case", "spec", "message"),
    [
        (
            "unknown probe",
            FactSpec("a.b", "shell", "id", FactType.TEXT, reason="r"),
            "Unknown probe",
        ),
        ("text without reason", FactSpec("a.b", "file", "/x", FactType.TEXT, "mode"), "reason"),
        (
            "choice without choices",
            FactSpec("a.b", "file", "/x", FactType.CHOICE, "k", "ini"),
            "choices",
        ),
        ("name shape", FactSpec("A b", "file", "/x", FactType.BOOLEAN, "exists"), "A fact name"),
        ("not an attribute", FactSpec("a.b", "file", "/x", FactType.BOOLEAN, "size"), "one of"),
        ("owner as a number", FactSpec("a.b", "file", "/x", FactType.NUMBER, "owner"), "TEXT|text"),
        (
            "mode as text",
            FactSpec("a.b", "file", "/x", FactType.TEXT, "mode", reason="r"),
            "number",
        ),
        ("many modes", FactSpec("a.b", "file", "/x", FactType.NUMBER, "mode", many=True), "one"),
        ("relative path", FactSpec("a.b", "file", "x", FactType.BOOLEAN, "exists"), "absolute"),
        (
            "a link is followed",
            FactSpec("a.b", "file", "/x", FactType.CHOICE, "type", choices=("file", "link")),
            "kinds of file",
        ),
        ("service count", FactSpec("a.b", "service", "ssh", FactType.NUMBER, "running"), "boolean"),
        ("service option", FactSpec("a.b", "service", "-h", FactType.BOOLEAN, "running"), "name"),
        (
            "tcp host",
            FactSpec("a.b", "tcp", "example.com:22", FactType.BOOLEAN, "open"),
            "server's",
        ),
        ("tcp shape", FactSpec("a.b", "tcp", "22", FactType.NUMBER, "version"), "version"),
        (
            "http host",
            FactSpec("a.b", "http", "https://example.com/", FactType.NUMBER, "status"),
            "server's",
        ),
        (
            "http status",
            FactSpec("a.b", "http", "http:80/", FactType.TEXT, "status", reason="r"),
            "number",
        ),
        (
            "http cookie",
            FactSpec("a.b", "http", "http:80/", FactType.TEXT, "Set-Cookie", reason="r"),
            "not a header",
        ),
        ("http count", FactSpec("a.b", "http", "http:80/", FactType.NUMBER, "x-count"), "presence"),
    ],
)
def test_invalid_entry_is_refused(catalog, case, spec, message):
    """add() and propose() raise FactError."""
    for write in (catalog.add, catalog.propose):
        with pytest.raises(FactError, match=message):
            write(spec)
    assert catalog.all() == catalog.proposals() == []


@pytest.mark.parametrize(
    "spec",
    [
        FactSpec("shadow.root", "file", "/etc/shadow", FactType.TEXT, "root", "passwd", reason="r"),
        FactSpec("app.secret", "file", "/srv/app/.env", FactType.TEXT, "SECRET", reason="r"),
        # POSIX keeps two leading slashes as they are, yet they name the same file.
        FactSpec("shadow.two", "file", "//etc/shadow", FactType.TEXT, "root", "passwd", reason="r"),
    ],
)
def test_contents_of_secret_files_cannot_be_read(catalog, spec):
    """An entry with a parser on a secret file is refused."""
    with pytest.raises(FactError, match="may hold secrets"):
        catalog.add(spec)


def test_attributes_and_service_states_are_kept_in_their_shapes(catalog):
    """CHK-06 (2026-12-19): owners and groups are names, mode is the number of the bits."""
    specs = [
        FactSpec("shadow.owner", "file", "/etc/shadow", FactType.TEXT, "owner", reason="a name"),
        FactSpec(
            "ssh.kind", "file", "/etc/ssh", FactType.CHOICE, "type", choices=("directory", "file")
        ),
        FactSpec("ssh.running", "service", "ssh", FactType.BOOLEAN, "running"),
        FactSpec("site.running", "service", "nginx@site-a.service", FactType.BOOLEAN, "running"),
        FactSpec("telnet.open", "tcp", "23", FactType.BOOLEAN, "open"),
        FactSpec("ssh.version", "tcp", "22", FactType.VERSION, "version"),
        FactSpec("web.status", "http", "https:443/health?full=1", FactType.NUMBER, "status"),
        FactSpec("web.hsts", "http", "https:443/", FactType.BOOLEAN, "Strict-Transport-Security"),
    ]
    for spec in specs:
        catalog.add(spec)
    assert catalog.all() == sorted(specs, key=lambda spec: spec.name)


def test_attributes_of_secret_files_can_be_read(catalog):
    spec = FactSpec("shadow.mode", "file", "/etc/shadow", FactType.NUMBER, "mode")
    catalog.add(spec)
    assert catalog.get("shadow.mode") == spec


def test_proposal_cannot_ask_for_root(catalog):
    with pytest.raises(FactError, match="cannot ask for root"):
        catalog.propose(FactSpec("a.b", "file", "/x", FactType.BOOLEAN, "exists", root=True))


def test_root_is_given_only_on_acceptance(catalog):
    catalog.propose(PORT)
    catalog.accept("sshd.port", root=True)
    assert catalog.get("sshd.port").root is True


def test_rejected_name_is_never_used_again(catalog):
    catalog.propose(PORT)
    catalog.reject("sshd.port")
    assert catalog.proposals() == []
    for write in (catalog.add, catalog.propose):
        with pytest.raises(FactError, match="already used"):
            write(PORT)


def test_only_proposals_are_decided(catalog):
    catalog.add(PORT)
    for decide in (catalog.accept, catalog.reject):
        with pytest.raises(FactError, match="There is no proposal"):
            decide("sshd.port")
    with pytest.raises(FactError, match="There is no proposal"):
        catalog.accept("nothing")


def test_who_decided_is_kept(database, catalog):
    admin = UserStore(database).create_admin("admin")
    catalog.add(PORT, actor=admin.id)
    catalog.propose(FactSpec("a.b", "file", "/x", FactType.BOOLEAN, "exists"))
    catalog.reject("a.b", actor=admin.id)
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT name, state, created_by, decided_by, decided_at IS NOT NULL FROM facts"
            " ORDER BY name"
        ).fetchall()
    assert rows == [
        ("a.b", "rejected", None, admin.id, True),
        ("sshd.port", "accepted", admin.id, admin.id, True),
    ]


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM facts",
        "UPDATE facts SET name = 'sshd.old_port'",
        "UPDATE facts SET subject = '/etc/shadow', parser = 'passwd'",
        "UPDATE facts SET state = 'rejected'",
        "UPDATE facts SET root = true",
        "UPDATE facts SET decided_by = NULL",
    ],
)
def test_names_and_decisions_cannot_be_changed_by_the_agent(database, catalog, statement):
    """The app role may only decide a proposal: names, what is read and decisions stay (CHK-06)."""
    catalog.add(PORT)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as connection:
        connection.execute(statement)
    assert catalog.get("sshd.port") == PORT
