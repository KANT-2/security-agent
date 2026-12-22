import importlib.util
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import psycopg
import pytest

from agent.probes import FactCatalog, FactError, FactSpec, FactType
from agent.probes.fact_catalog import _validate
from agent.users import UserStore

PORT = FactSpec("sshd.port", "tcp", "22", FactType.BOOLEAN, "open")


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
    kind = FactSpec(
        "run.php_fpm.type",
        "file",
        "/run/php/php-fpm.sock",
        FactType.CHOICE,
        "type",
        ("socket", "file"),
        reason="r",
        root=True,
    )
    modules = FactSpec(
        "kernel.modules", "kernel", "", FactType.TEXT, "modules", many=True, reason="loaded"
    )
    for spec in (kind, modules):
        catalog.add(spec)
        assert FactCatalog(database).get(spec.name) == spec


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
            FactSpec("a.b", "file", "/x", FactType.CHOICE, "type"),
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
            "path no sudo rule can name",
            FactSpec("a.b", "file", "/etc/a b", FactType.BOOLEAN, "exists"),
            "letters, digits",
        ),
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
        (
            "sshd file",
            FactSpec("a.b", "sshd", "/etc/ssh/sshd_config", FactType.NUMBER, "port"),
            "key alone",
        ),
        ("sshd case", FactSpec("a.b", "sshd", "", FactType.NUMBER, "MaxAuthTries"), "lowercase"),
        ("sshd version", FactSpec("a.b", "sshd", "", FactType.VERSION, "version"), "one of"),
        ("kernel state", FactSpec("a.b", "kernel", "", FactType.NUMBER, "uptime"), "one of"),
        (
            "kernel setting as a file",
            FactSpec("a.b", "kernel", "/proc/sys/a/b", FactType.NUMBER, "setting"),
            "as sysctl names it",
        ),
        (
            "kernel setting as text",
            FactSpec("a.b", "kernel", "a.b", FactType.TEXT, "setting", reason="r"),
            "one number",
        ),
        (
            "one kernel module",
            FactSpec("a.b", "kernel", "", FactType.TEXT, "modules", reason="r"),
            "many text",
        ),
        (
            "kernel module by name",
            FactSpec("a.b", "kernel", "tipc", FactType.TEXT, "modules", many=True, reason="r"),
            "no subject",
        ),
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
        FactSpec("shadow.root", "file", "/etc/shadow", FactType.TEXT, "root", reason="r"),
        FactSpec("app.secret", "file", "/srv/app/.env", FactType.TEXT, "SECRET", reason="r"),
        # POSIX keeps two leading slashes as they are, yet they name the same file.
        FactSpec("shadow.two", "file", "//etc/shadow", FactType.TEXT, "root", reason="r"),
    ],
)
def test_contents_of_secret_files_cannot_be_read(catalog, spec):
    """An entry that reads anything but the attributes of a secret file is refused."""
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
        FactSpec("sshd.max_auth_tries", "sshd", "", FactType.NUMBER, "maxauthtries", root=True),
    ]
    for spec in specs:
        catalog.add(spec)
    # Whether "ssh.kind" or "sshd.max_auth_tries" comes first is up to the database's collation.
    assert sorted(catalog.all(), key=lambda spec: spec.name) == sorted(
        specs, key=lambda spec: spec.name
    )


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


def test_what_only_root_can_read_is_accepted_with_root_only(catalog):
    """SRV-05: without root it would never be read, and an accepted entry cannot be changed."""
    setting = FactSpec("sshd.log_level", "sshd", "", FactType.TEXT, "loglevel", reason="r")
    with pytest.raises(FactError, match="'sshd.log_level' can be read only as root"):
        catalog.add(setting)
    catalog.propose(setting)
    with pytest.raises(FactError, match="without --root it would never be read"):
        catalog.accept("sshd.log_level")
    # It still waits, to be accepted as it should be.
    assert catalog.proposals() == [setting]
    catalog.accept("sshd.log_level", root=True)
    assert catalog.get("sshd.log_level").root is True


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


def migration(name):
    """A migration that adds entries to the catalog, as it writes them (CHK-06)."""
    path = Path(__file__).parents[2] / f"migrations/versions/{name}.py"
    spec = importlib.util.spec_from_file_location(f"catalog_{name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_first_catalog_is_accepted_as_chosen(database, empty_database, postgres, monkeypatch):
    """CHK-06 (2026-12-19): account files, services and ports, and sshd's settings.

    Its statements run on the emptied tables as the migration runs them, twice: an entry already
    there stays as it is.
    """
    module = migration("0017_first_fact_catalog")
    statements = []
    monkeypatch.setattr(module.op, "execute", statements.append)
    module.upgrade()
    catalog = FactCatalog(database)
    mine = FactSpec(
        "sshd.max_auth_tries", "sshd", "", FactType.TEXT, "maxauthtries", reason="r", root=True
    )
    catalog.add(mine)
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        for statement in statements * 2:
            owner.execute(statement)
    entries = catalog.all()
    assert len(entries) == 40
    for entry in entries:
        _validate(entry)
    by_name = {entry.name: entry for entry in entries}
    assert by_name["sshd.max_auth_tries"] == mine
    assert {name for name, entry in by_name.items() if entry.root} == {
        "sshd.permit_root_login",
        "sshd.password_authentication",
        "sshd.permit_empty_passwords",
        "sshd.max_auth_tries",
        "sshd.x11_forwarding",
    }
    assert {entry.probe for entry in entries} == {"file", "tcp", "service", "sshd"}
    assert by_name["etc.shadow.mode"] == FactSpec(
        "etc.shadow.mode",
        "file",
        "/etc/shadow",
        FactType.NUMBER,
        "mode",
        reason="Who may read or change /etc/shadow",
    )
    assert by_name["telnet.port_open"].subject == "23"
    assert by_name["nfs_server.running"].subject == "nfs-server"
    # Attributes only: no entry reads the contents of a file.
    assert catalog.proposals() == []


def test_the_facts_for_known_vulnerabilities_are_accepted_as_chosen(
    database, empty_database, postgres, monkeypatch
):
    """CHK-06 (2026-12-21): sshd, pkexec, cups-browsed, hosts.equiv and the kernel. Only sshd's
    are read as root, through the rule its other settings already have."""
    module = migration("0028_kernel_facts")
    statements = []
    monkeypatch.setattr(module.op, "execute", statements.append)
    module.upgrade()
    catalog = FactCatalog(database)
    mine = FactSpec("sshd.ciphers", "sshd", "", FactType.TEXT, "ciphers", reason="r", root=True)
    catalog.add(mine)
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        for statement in statements * 2:
            owner.execute(statement)
    entries = {entry.name: entry for entry in catalog.all()}
    for entry in entries.values():
        _validate(entry)
    assert {name: (entry.probe, entry.root) for name, entry in entries.items()} == {
        "sshd.login_grace_time": ("sshd", True),
        "sshd.ciphers": ("sshd", True),
        "sshd.macs": ("sshd", True),
        "usr.bin.pkexec.exists": ("file", False),
        "usr.bin.pkexec.mode": ("file", False),
        "cups_browsed.running": ("service", False),
        "etc.hosts_equiv.mode": ("file", False),
        "kernel.unprivileged_userns": ("kernel", False),
        "net.ipv4.tcp_sack": ("kernel", False),
        "kernel.unprivileged_bpf_disabled": ("kernel", False),
        "kernel.modules": ("kernel", False),
        "kernel.modules_blocked": ("kernel", False),
    }
    # An entry an administrator made stays as it is.
    assert entries["sshd.ciphers"] == mine
    assert entries["sshd.macs"].many
    assert entries["net.ipv4.tcp_sack"].subject == "net.ipv4.tcp_sack"


def test_the_facts_of_program_settings_are_accepted_as_chosen(
    database, empty_database, postgres, monkeypatch
):
    """CHK-06 (2026-12-21): what Samba and nginx use. None is read as root."""
    module = migration("0030_program_settings")
    statements = []
    monkeypatch.setattr(module.op, "execute", statements.append)
    module.upgrade()
    catalog = FactCatalog(database)
    mine = FactSpec("nginx.http2", "tcp", "443", FactType.BOOLEAN, "open")
    catalog.add(mine)
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        for statement in statements * 2:
            owner.execute(statement)
    entries = {entry.name: entry for entry in catalog.all()}
    for entry in entries.values():
        _validate(entry)
    # An entry an administrator made stays as it is.
    assert entries.pop("nginx.http2") == mine
    assert {name: (entry.probe, entry.key, entry.type) for name, entry in entries.items()} == {
        "samba.server_schannel": ("samba", "server_schannel", FactType.CHOICE),
        "samba.nt_pipe_support": ("samba", "nt_pipe_support", FactType.BOOLEAN),
        "samba.fruit_default_options": ("samba", "fruit_default_options", FactType.BOOLEAN),
        "nginx.mp4": ("nginx", "mp4", FactType.BOOLEAN),
        "nginx.http2_max_concurrent_streams": (
            "nginx",
            "http2_max_concurrent_streams",
            FactType.NUMBER,
        ),
        "nginx.php_unchecked_path_info": ("nginx", "php_unchecked_path_info", FactType.BOOLEAN),
    }
    assert entries["samba.server_schannel"].choices == ("yes", "no", "auto")
    assert not any(entry.root or entry.subject for entry in entries.values())


@pytest.mark.parametrize(
    ("version", "probe", "names"),
    [
        ("0037_bind_setting", "bind", ["named.dnssec_validation"]),
        (
            "0038_tomcat_settings",
            "tomcat",
            ["tomcat.ajp_without_secret", "tomcat.partial_put_writes"],
        ),
    ],
)
def test_the_facts_of_bind_and_tomcat_are_accepted_as_chosen(
    database, empty_database, postgres, monkeypatch, version, probe, names
):
    """CHK-06 (2026-12-22, #206): not read as root. Run again, it changes nothing."""
    module = migration(version)
    statements = []
    monkeypatch.setattr(module.op, "execute", statements.append)
    module.upgrade()
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        for statement in statements * 2:
            owner.execute(statement)
    entries = FactCatalog(database).all()
    assert sorted(entry.name for entry in entries) == names
    for entry in entries:
        _validate(entry)
        assert (entry.probe, entry.key) == (probe, entry.name.partition(".")[2])
        assert (entry.type, entry.subject, entry.root) == (FactType.BOOLEAN, "", False)


@pytest.mark.parametrize(
    "changes",
    [
        # Where it is read from is the probe's to say, never an entry's.
        {"subject": "/srv/app/nginx.conf"},
        {"key": "ssl_certificate_key"},
        {"type": FactType.NUMBER},
        {"many": True},
        {"probe": "samba"},
        {"probe": "bind"},
        {"probe": "tomcat"},
        {"probe": "samba", "key": "server_schannel", "type": FactType.CHOICE, "choices": ("on",)},
    ],
)
def test_a_program_setting_is_one_its_probe_reads(changes):
    entry = FactSpec("nginx.mp4", "nginx", "", FactType.BOOLEAN, "mp4", reason="r")
    _validate(entry)
    with pytest.raises(FactError):
        _validate(replace(entry, **changes))


def test_entries_that_asked_for_the_contents_of_a_file_are_never_read(
    database, empty_database, postgres, monkeypatch
):
    """CHK-06 (2026-12-22): a proposal with a parser is turned down. An accepted one cannot be
    changed, so the catalog leaves it out, and its name stays taken."""
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        for name, state in (("app.debug", "proposed"), ("app.port", "accepted")):
            owner.execute(
                "INSERT INTO facts (name, probe, subject, type, key, parser, choices, many,"
                " reason, root, state) VALUES (%s, 'file', '/srv/app/settings.ini', 'text',"
                " 'mode', 'ini', '{}', false, 'r', false, %s)",
                (name, state),
            )
    module = migration("0031_unreadable_facts")
    statements = []
    monkeypatch.setattr(module.op, "execute", statements.append)
    module.upgrade()
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        for statement in statements * 2:
            owner.execute(statement)
        states = dict(owner.execute("SELECT name, state FROM facts ORDER BY name").fetchall())
    assert states == {"app.debug": "rejected", "app.port": "accepted"}
    catalog = FactCatalog(database)
    # Read as it is written, it would be the mode of the file, which it never meant.
    assert catalog.all() == catalog.proposals() == []
    with pytest.raises(FactError):
        catalog.get("app.port")
    with pytest.raises(FactError, match="already used"):
        catalog.add(FactSpec("app.port", "file", "/srv/app/settings.ini", FactType.NUMBER, "mode"))
    catalog.add(FactSpec("app.mode", "file", "/srv/app/settings.ini", FactType.NUMBER, "mode"))
    assert [entry.name for entry in catalog.all()] == ["app.mode"]


def test_the_running_services_are_accepted_as_one_list(
    database, empty_database, postgres, monkeypatch
):
    """#99: one entry that names no service, not read as root."""
    module = migration("0040_exposure")
    statements = []
    monkeypatch.setattr(module.op, "execute", statements.append)
    settings = SimpleNamespace(attributes={"app_role": "app"})
    monkeypatch.setattr(module, "context", SimpleNamespace(config=settings))
    module.upgrade()
    added = [statement for statement in statements if statement.startswith("INSERT")]
    with psycopg.connect(postgres.owner_url, autocommit=True) as owner:
        for statement in added * 2:
            owner.execute(statement)
    [entry] = FactCatalog(database).all()
    _validate(entry)
    assert (entry.name, entry.root, entry.many) == ("services.running", False, True)
    for wrong in ({"subject": "ssh"}, {"many": False}, {"type": FactType.BOOLEAN}):
        with pytest.raises(FactError):
            _validate(replace(entry, **wrong))
