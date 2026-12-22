"""CHK-01: what Tomcat uses, worked out from settings files the real command reads.

What an app does with a partial PUT is what Tomcat 11.0.22 of Debian 13 answered to one sent to
such an app (2026-12-22). The code that combines the files is the same from 8.5 to 11."""

import asyncio
import os
import re
import subprocess
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, RootReader, SshSession, Target, commands
from agent.probes import FactSpec, FactType
from agent.probes.tomcat_file import TomcatFile
from agent.probes.tomcat_probe import TOMCAT_KEYS, TomcatProbe
from agent.probes.tomcat_servlets import TomcatServlets
from agent.probes.tomcat_settings import TomcatSettings
from agent.probes.xml_element import XmlElement
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")
PASSWORD = "not-a-real-password"
DEFAULT = "org.apache.catalina.servlets.DefaultServlet"
WEBDAV = "org.apache.catalina.servlets.WebdavServlet"
ELSEWHERE = "some settings may be in a place that is not read"
CONF, APPS = "etc/tomcat", "var/lib/tomcat/webapps"


def server_xml(connectors="", host='<Host name="localhost" appBase="webapps"/>'):
    """As Tomcat 9.0.98 has it, shortened, with a password in each place that may hold one."""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Server port="8005" shutdown="{PASSWORD}">
  <GlobalNamingResources><Resource name="db" password="{PASSWORD}"/></GlobalNamingResources>
  <Service name="Catalina">
    <Connector port="8080" protocol="HTTP/1.1" redirectPort="8443" />
    <Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol">
      <SSLHostConfig><Certificate certificateKeystorePassword="{PASSWORD}"/></SSLHostConfig>
    </Connector>
    <!-- <Connector protocol="AJP/1.3" address="::1" port="8009" /> -->
    {connectors}
    <Engine name="Catalina" defaultHost="localhost">{host}</Engine>
  </Service>
</Server>
"""


def setting(name, value):
    return f"<init-param><param-name>{name}</param-name><param-value>{value}</param-value></init-param>"


def servlet(*inner, name="default", kind=""):
    kind = kind and f"<servlet-class>{kind}</servlet-class>"
    return f"<servlet><servlet-name>{name}</servlet-name>{kind}{''.join(inner)}</servlet>"


def web(*inner):
    secret = f"<context-param><param-value>{PASSWORD}</param-value></context-param>"
    return f'<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee">{secret}{"".join(inner)}</web-app>'


WRITES, READS = setting("readonly", "false"), setting("readonly", "true")
WHOLE = setting("allowPartialPut", "false")


def shared(*inner):
    """The web.xml all apps share, with the default servlet as Tomcat has it."""
    return web(servlet(setting("debug", "0"), *inner, kind=DEFAULT), servlet(name="jsp", kind="J"))


class FakeServer:
    """Runs the command on this computer, on the files of `folder`, laid out as RHEL does."""

    def __init__(self, folder, monkeypatch, files=None):
        self.folder = folder
        (folder / APPS).mkdir(parents=True)
        for path, text in {
            f"{CONF}/server.xml": server_xml(),
            f"{CONF}/web.xml": shared(),
            f"{CONF}/context.xml": f'<Context><Resource password="{PASSWORD}"/></Context>',
            f"{CONF}/tomcat-users.xml": f'<user password="{PASSWORD}-of-a-user"/>',
            **(files or {}),
        }.items():
            self.write(path, text)
        monkeypatch.setattr(commands, "TOMCAT_CONFS", f"{folder}{commands.TOMCAT_CONFS}")
        places = tuple(f"{folder}{place}" for place in commands.TOMCAT_APPS)
        monkeypatch.setattr(commands, "TOMCAT_APPS", places)
        monkeypatch.setattr(commands, "TOMCAT_OTHERS", f"{folder}{commands.TOMCAT_OTHERS}")
        self.results = []

    def write(self, path, text):
        file = self.folder / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        return file

    async def run(self, command):
        done = await asyncio.to_thread(
            subprocess.run, list(command.arguments), capture_output=True, text=True, check=False
        )
        self.results.append(CommandResult(done.returncode, done.stdout, done.stderr))
        return self.results[-1]


def fact(key):
    return FactSpec(f"tomcat.{key}", "tomcat", "", TOMCAT_KEYS[key], key)


AJP, PUT = fact("ajp_without_secret"), fact("partial_put_writes")


def read(session, spec):
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    return asyncio.run(TomcatProbe().read(target, spec))


def unknown(session, spec):
    with pytest.raises(UnknownError) as raised:
        read(session, spec)
    found = raised.value.unknown
    assert found.subject == spec.name
    return found.reason, found.detail


def test_tomcat_as_it_is_installed_uses_neither(tmp_path, monkeypatch):
    server = FakeServer(
        tmp_path,
        monkeypatch,
        {
            f"{APPS}/ROOT/index.jsp": "",
            f"{APPS}/ROOT/WEB-INF/web.xml": web(),
            f"{APPS}/shop.war": "",
            f"{APPS}/shop/WEB-INF/web.xml": web(servlet(name="shop", kind="shop.Shop")),
        },
    )
    assert (read(server, AJP), read(server, PUT)) == (False, False)


@pytest.mark.parametrize(
    ("connector", "answer"),
    [
        # Up to 9.0.30 this was in the server.xml Tomcat came with (CVE-2020-1938).
        ('port="8009" protocol="AJP/1.3" redirectPort="8443"', True),
        ('port="8009" protocol="AJP/1.3" secretRequired="false"', True),
        ('port="8009" protocol="org.apache.coyote.ajp.AjpNio2Protocol"', True),
        # An empty one is none to Tomcat.
        ('port="8009" protocol="AJP/1.3" secret=""', True),
        (f'port="8009" protocol="AJP/1.3" secret="{PASSWORD}"', False),
        (f'port="8009" protocol="AJP/1.3" secretRequired="false" secret="{PASSWORD}"', False),
        (f'port="8009" protocol="AJP/1.3" requiredSecret="{PASSWORD}"', False),
        ('port="8009"', False),
        ('port="8009" protocol="org.apache.coyote.http11.Http11AprProtocol"', False),
        # What stands for these is in another file, or is known to Tomcat alone.
        ('port="8009" protocol="AJP/1.3" secret="${ajp.secret}"', None),
        ('port="8009" protocol="${ajp.protocol}"', None),
        (f'port="8009" protocol="com.example.{PASSWORD}"', None),
    ],
)
def test_an_ajp_connector_needs_a_secret(connector, answer, tmp_path, monkeypatch):
    text = server_xml(f"<Connector {connector} />")
    server = FakeServer(tmp_path, monkeypatch, {f"{CONF}/server.xml": text})
    if answer is None:
        reason, detail = unknown(server, AJP)
        assert reason is UnknownReason.INCOMPLETE
        assert PASSWORD not in detail
        # One that is sure is enough.
        both = server_xml(f'<Connector {connector} /><Connector protocol="AJP/1.3" />')
        server.write(f"{CONF}/server.xml", both)
        answer = True
    assert read(server, AJP) is answer


def test_only_connectors_of_a_service_count(tmp_path, monkeypatch):
    """Tomcat passes over the same words in another place of the file."""
    host = '<Host name="x"><Connector protocol="AJP/1.3"/></Host>'
    server = FakeServer(tmp_path, monkeypatch, {f"{CONF}/server.xml": server_xml(host=host)})
    assert read(server, AJP) is False


# An app's web.xml and tomcat-web.xml, and whether it takes a partial PUT: where the web.xml all
# apps share says nothing, where it takes writes but no partial ones, and where it takes both.
APP_SETTINGS = {
    "no settings": (None, None, False, False, True),
    "writes": (web(servlet(WRITES)), None, True, False, True),
    "only whole files": (web(servlet(WRITES, WHOLE)), None, False, False, False),
    "reads": (web(servlet(READS)), None, False, False, False),
    "partial": (web(servlet(setting("allowPartialPut", "true"))), None, False, True, True),
    "WebDAV": (web(servlet(WRITES, name="dav", kind=WEBDAV)), None, True, True, True),
    "another name": (web(servlet(WRITES, name="files", kind=DEFAULT)), None, True, True, True),
    "a servlet of its own": (web(servlet(WRITES, kind="shop.Files")), None, False, False, False),
    "tomcat-web.xml": (web(), web(servlet(WRITES)), True, False, True),
    "web.xml is first": (web(servlet(READS)), web(servlet(WRITES)), False, False, False),
    "each says one": (web(servlet(WRITES)), web(servlet(WHOLE)), False, False, False),
    "any other word": (web(servlet(setting("readonly", "no"))), None, True, False, True),
    "capitals": (web(servlet(setting("readonly", "TRUE"))), None, False, False, False),
    "spaces": (web(servlet(setting("\n readonly ", " false\n"))), None, True, False, True),
    "the first of two": (web(servlet(READS, WRITES)), None, False, False, False),
    "the last servlet": (web(servlet(WRITES), servlet(READS)), None, False, False, False),
    "a comment": (web(servlet(f"<!--{WRITES}-->")), None, False, False, True),
    "in pieces": (
        web(servlet(setting("read<!-- -->only", "<![CDATA[fal]]>&#115;e"))),
        None,
        True,
        False,
        True,
    ),
    "an old document type": (
        '<!DOCTYPE web-app PUBLIC "-//Sun Microsystems, Inc.//DTD Web Application 2.3//EN"'
        ' "http://java.sun.com/dtd/web-app_2_3.dtd">' + web(servlet(WRITES)),
        None,
        True,
        False,
        True,
    ),
    "a prefix Tomcat does not know": (
        re.sub("<(/?)", r"<\1j:", web(servlet(WRITES))),
        None,
        False,
        False,
        True,
    ),
    "from another place": (
        web(servlet(setting("readonly", "${app.readonly}"))),
        None,
        None,
        False,
        None,
    ),
}


@pytest.mark.parametrize("app", APP_SETTINGS.values(), ids=APP_SETTINGS)
def test_an_app_changes_what_it_shares_as_tomcat_does_it(app):
    *texts, alone, whole, writes = app
    own, tomcat = (
        TomcatServlets.read(TomcatFile("missing" if text is None else "read", text or ""))
        for text in texts
    )
    for defaults, expected in (((), alone), ((WRITES, WHOLE), whole), ((WRITES,), writes)):
        base = TomcatServlets.read(TomcatFile("read", shared(*defaults)))
        assert own.over(tomcat).over(base).partial_put_writes() is expected


def test_one_app_or_the_file_all_share_is_enough(tmp_path, monkeypatch):
    """CVE-2025-24813. An app that cannot be read does not hide another one."""
    server = FakeServer(tmp_path, monkeypatch, {f"{APPS}/shop/WEB-INF/web.xml": "<broken"})
    assert unknown(server, PUT)[0] is UnknownReason.COLLECTION_FAILED
    app = server.write(f"{APPS}/files/WEB-INF/tomcat-web.xml", web(servlet(WRITES)))
    assert read(server, PUT) is True
    app.unlink()
    server.write(f"{CONF}/web.xml", shared(WRITES))
    assert read(server, PUT) is True


CONTEXT = f"{CONF}/Catalina/localhost/shop.xml"


@pytest.mark.parametrize(
    ("path", "text", "known"),
    [
        (f"{APPS}/shop.war", "", False),
        (CONTEXT, f'<Context docBase="/opt/{PASSWORD}"/>', False),
        (CONTEXT, f'<Context altDDName="/opt/{PASSWORD}"/>', False),
        (CONTEXT, f'<Context reloadable="true"><Resource password="{PASSWORD}"/></Context>', True),
        (f"{CONF}/context.xml", '<Context defaultWebXml="conf/other.xml"/>', False),
        (f"{CONF}/Catalina/localhost/context.xml.default", '<Context altDDName="x"/>', False),
        (f"{CONF}/Catalina/localhost/web.xml.default", web(), False),
        (f"{APPS}/shop/META-INF/context.xml", '<Context altDDName="x"/>', False),
        # Tomcat passes over this one here.
        (f"{APPS}/shop/META-INF/context.xml", '<Context docBase="shop"/>', True),
        ("var/lib/tomcats/second/conf/server.xml", server_xml(), False),
        ("etc/tomcat second/server.xml", server_xml(), False),
        (f"{CONF}/server.xml", server_xml(host='<Host appBase="/srv/apps"/>'), False),
        (f"{CONF}/server.xml", server_xml(host='<Host appBase="${apps}"/>'), False),
        (f"{CONF}/server.xml", server_xml(host='<Host xmlBase="conf/x"/>'), False),
        (f"{CONF}/server.xml", server_xml(host='<Host appBase="webapps/"/>'), True),
        (f"{CONF}/server.xml", server_xml(host='<Host><Context docBase="/a"/></Host>'), False),
        (f"{CONF}/server.xml", server_xml(host='<Host><Context docBase=".."/></Host>'), False),
        (f"{CONF}/server.xml", server_xml(host='<Host><Context docBase="a.war"/></Host>'), False),
        (f"{CONF}/server.xml", server_xml(host='<Host><Context docBase="shop"/></Host>'), True),
        (f"{CONF}/server.xml", server_xml(host='<Host><Context altDDName="/a"/></Host>'), False),
    ],
)
def test_writes_are_off_only_if_every_app_was_read(tmp_path, monkeypatch, path, text, known):
    """CHK-04: an app or its settings may be in a place this does not read."""
    server = FakeServer(tmp_path, monkeypatch, {f"{APPS}/shop/WEB-INF/web.xml": web()})
    if path.endswith(".war"):
        path = f"{APPS}/packed.war"
    server.write(path, text)
    if known:
        assert read(server, PUT) is False
    else:
        assert unknown(server, PUT) == (UnknownReason.INCOMPLETE, ELSEWHERE)


@pytest.mark.parametrize(
    "path",
    [
        CONF,
        f"{CONF}/web.xml",
        f"{CONF}/server.xml",
        f"{CONF}/context.xml",
        f"{CONF}/Catalina",
        f"{CONF}/Catalina/localhost",
        CONTEXT,
        APPS,
        f"{APPS}/shop",
        f"{APPS}/shop/WEB-INF",
        f"{APPS}/shop/WEB-INF/web.xml",
        f"{APPS}/shop/META-INF",
        f"{APPS}/shop/META-INF/context.xml",
    ],
)
def test_settings_the_account_may_not_read_are_denied(tmp_path, monkeypatch, path):
    """As on Debian, where only root and the group of Tomcat may read them. Nothing is said to be
    missing or off because of it (CHK-04)."""
    files = {
        CONTEXT: "<Context/>",
        f"{APPS}/shop/WEB-INF/web.xml": web(),
        f"{APPS}/shop/META-INF/context.xml": "<Context/>",
    }
    server = FakeServer(tmp_path, monkeypatch, files)
    assert read(server, PUT) is False
    mode = (tmp_path / path).stat().st_mode
    (tmp_path / path).chmod(0)
    try:
        assert unknown(server, PUT) == (UnknownReason.PERMISSION_DENIED, "")
        # The apps have no part in the other fact.
        if path in (CONF, f"{CONF}/server.xml"):
            assert unknown(server, AJP) == (UnknownReason.PERMISSION_DENIED, "")
        else:
            assert read(server, AJP) is False
    finally:
        (tmp_path / path).chmod(mode)


def test_every_tomcat_of_the_server_is_read(tmp_path, monkeypatch):
    """Debian may have two versions. One that may not be read does not hide the other."""
    server = FakeServer(tmp_path, monkeypatch, {"etc/tomcat9/server.xml": server_xml()})
    # Its apps are in neither place.
    assert read(server, AJP) is False
    assert unknown(server, PUT) == (UnknownReason.INCOMPLETE, ELSEWHERE)
    server.write("srv/tomcat9/webapps/files/WEB-INF/web.xml", web(servlet(WRITES, kind=DEFAULT)))
    server.write("etc/tomcat9/server.xml", server_xml('<Connector protocol="AJP/1.3"/>'))
    (tmp_path / CONF / "server.xml").chmod(0)
    assert (read(server, AJP), read(server, PUT)) == (True, True)


def test_a_server_without_tomcat_is_unknown(tmp_path, monkeypatch):
    server = FakeServer(tmp_path, monkeypatch)
    (tmp_path / CONF / "server.xml").unlink()
    for spec in (AJP, PUT):
        assert unknown(server, spec) == (
            UnknownReason.NOT_COLLECTED,
            "there are no Tomcat settings",
        )


def test_only_the_files_it_needs_are_read(tmp_path, monkeypatch):
    """CHK-06: no user of Tomcat, no file that describes an app, no name of an app, and no key a
    link leads to. What is too large, or no file, is not waited for (SEC-06)."""
    server = FakeServer(
        tmp_path,
        monkeypatch,
        {
            f"{CONF}/web.xml": shared(),
            CONTEXT: "<Context><Resource password='in-a-context'/></Context>",
            f"{APPS}/payroll/WEB-INF/web.xml": "<web-app/>",
            f"{APPS}/payroll/WEB-INF/classes/app.properties": "in-an-app",
            "home/site.key": "in-a-key",
        },
    )
    assert read(server, PUT) is False
    file = tmp_path / APPS / "payroll/WEB-INF/web.xml"
    skipped = (UnknownReason.INCOMPLETE, "a settings file is too large or may hold keys")
    file.unlink()
    file.symlink_to(tmp_path / "home/site.key")
    assert unknown(server, PUT) == skipped
    file.unlink()
    file.write_text(" " * (commands.TOMCAT_FILE_BYTES + 1))
    assert unknown(server, PUT) == skipped
    file.unlink()
    os.mkfifo(file)
    assert unknown(server, PUT) == skipped
    printed = "".join(result.stdout + result.stderr for result in server.results)
    for word in ("-of-a-user", "in-a-context", "payroll", "in-an-app", "in-a-key"):
        assert word not in printed


def test_more_apps_than_the_limit_are_not_said_to_be_read(tmp_path, monkeypatch):
    monkeypatch.setattr(commands, "TOMCAT_APP_COUNT", 2)
    server = FakeServer(tmp_path, monkeypatch, {f"{APPS}/{n}/index.html": "" for n in range(2)})
    assert read(server, PUT) is False
    server.write(f"{APPS}/2/index.html", "")
    assert unknown(server, PUT) == (UnknownReason.INCOMPLETE, ELSEWHERE)


BROKEN = {
    "not closed": f'<Server password="{PASSWORD}"><web-app><servlet>',
    "not XML": PASSWORD,
    "empty": "",
    "another file": f'<other password="{PASSWORD}"/>',
    "an entity": f'<!DOCTYPE x [<!ENTITY p "{PASSWORD}">]><Server p="&p;"/>',
    "an unknown entity": f"<web-app>&{PASSWORD};</web-app>",
    "a wrong sign": f"<Server {PASSWORD}=1/>",
    "half a letter": f'<Server password="{PASSWORD}\udce9"/>',
}


@pytest.mark.parametrize("text", BROKEN.values(), ids=BROKEN)
def test_a_password_in_settings_that_cannot_be_read_is_in_no_message(text, caplog):
    """CHK-06 (#206): not in the error, what led to it, or the logs."""
    caplog.set_level("DEBUG")
    [settings] = TomcatSettings.parse(
        f"\x1etomcat\tserver.xml\tread\n{text}\x1etomcat\tweb.xml\tread\n{shared()}"
    )
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(
        0, f"\x1etomcat\tserver.xml\tread\n{text}\x1etomcat\tweb.xml\tread\n{shared()}", ""
    )
    assert PASSWORD not in repr(settings) + repr(settings.files)
    for spec in (AJP, PUT):
        with pytest.raises(UnknownError) as raised:
            read(session, spec)
        assert raised.value.unknown.reason is UnknownReason.COLLECTION_FAILED
        error, told = raised.value, []
        while error is not None:
            told.append(f"{error!r} {error.args} {error.__dict__}")
            error = error.__cause__ or error.__context__
        assert PASSWORD not in "".join(told) + caplog.text


def test_an_entity_brings_in_nothing(tmp_path):
    """SEC-06: neither a file of this computer nor a text that grows without end."""
    (tmp_path / "secret").write_text(PASSWORD)
    many = "".join(f'<!ENTITY e{n} "{f"&e{n - 1};" * 10}">' for n in range(1, 10))
    for text in (
        f'<!DOCTYPE x [<!ENTITY f SYSTEM "{(tmp_path / "secret").as_uri()}">]><x>&f;</x>',
        f'<!DOCTYPE x [<!ENTITY % f SYSTEM "{(tmp_path / "secret").as_uri()}"> %f;]><x/>',
        f'<!DOCTYPE x [<!ENTITY e0 "a">{many}]><x>&e9;</x>',
        '<!DOCTYPE x SYSTEM "x.dtd"><x>&f;</x>',
    ):
        with pytest.raises(ValueError, match="^a settings file is not XML that can be read$"):
            XmlElement.parse(text)
    deep = XmlElement.parse("<x>" * 20_000 + "</x>" * 20_000)
    assert [each.name for each in deep.find("x", "x")] == ["x"]


@pytest.mark.parametrize(
    "output",
    [
        "Welcome!\n",
        "Welcome!\n\x1etomcat\tserver.xml\tmissing\n\x1etomcat\tweb.xml\tmissing\n",
        "\x1e",
        "\x1etomcat\tserver.xml\tmissing\n",
        "\x1etomcat\tserver.xml\tlost\n\x1etomcat\tweb.xml\tmissing\n",
        "\x1etomcat\tserver.xml\tmissing\n\x1etomcat\tweb.xml\tmissing\n\x1etomcat\tapp\tmissing\n",
        "\x1etomcat\tserver.xml\tmissing\n\x1etomcat\tweb.xml\tmissing\n\x1etomcat\tapps\tread\n",
        "\x1etomcat\tserver.xml\tmissing\n\x1etomcat\tweb.xml\tmissing\n\x1etomcat\tusers\tread\n",
    ],
)
def test_output_that_is_not_the_scripts_is_unknown(output):
    with pytest.raises(UnknownError) as raised:
        TomcatSettings.parse(output)
    assert raised.value.unknown.reason is UnknownReason.COLLECTION_FAILED


def test_other_settings_are_refused():
    session = create_autospec(SshSession, instance=True)
    spec = FactSpec("tomcat.x", "tomcat", "", FactType.TEXT, "files", reason="r")
    assert unknown(session, spec) == (UnknownReason.COLLECTION_FAILED, "not a Tomcat setting")
    session.run.assert_not_called()
