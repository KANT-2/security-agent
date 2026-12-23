import asyncio
import re
import socket
import sys
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, Mock, create_autospec

import asyncssh
import httpx
import pytest
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage, HumanMessage
from langgraph.checkpoint.base import empty_checkpoint

from agent import cli
from agent.access import HostKey, OperatingSystem, commands, render_sudo_rules
from agent.advisories import AdvisoryError, OsvClient
from agent.application import Application
from agent.assistant import CLASSIFY_LOCK, PostedResult
from agent.assistant.task_agent import ANSWER_TOOL
from agent.checks import (
    Activation,
    ActivationState,
    Author,
    Check,
    CheckExample,
    CheckStore,
    CheckTrial,
)
from agent.models import PROVIDERS, available_providers
from agent.notify import Delivery
from agent.probes import FactCatalog, FactSpec, FactType
from agent.remediation import Impact, Restart, ServerImpact
from agent.results import CheckResult, FixStatus, Status, Unknown, UnknownError, UnknownReason
from agent.scan import SuppressionTarget, scheduled_scan
from agent.servers import Server, ServerError
from agent.snapshots import Snapshot
from agent.storage import PostgresCheckpointer


@pytest.fixture
def app(monkeypatch, tmp_path, postgres, database, empty_database):
    monkeypatch.setenv("VULN_AGENT_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    monkeypatch.setattr(cli, "load_dotenv", lambda path: None)
    app = Application(tmp_path, database)
    monkeypatch.setattr(cli, "Application", lambda data, database: app)
    return app


@pytest.fixture
def run(monkeypatch):
    def run(*arguments):
        monkeypatch.setattr("sys.argv", ["vuln-agent", *arguments])
        return cli.main()

    return run


@pytest.mark.parametrize(("answer", "code", "saved"), [("yes", 0, 1), ("no", 1, 0), ("", 1, 0)])
def test_server_is_registered_only_after_confirming_its_host_key(
    app, run, monkeypatch, capsys, lab, answer, code, saved
):
    host_key = create_autospec(
        HostKey,
        instance=True,
        fingerprint="SHA256:abc",
        public_key="key",
        algorithm="ssh-ed25519",
        server_file="/etc/ssh/ssh_host_ed25519_key.pub",
    )
    monkeypatch.setattr(cli.HostKey, "fetch", AsyncMock(return_value=host_key))
    monkeypatch.setattr("builtins.input", lambda prompt: answer)
    register = create_autospec(app.register)
    monkeypatch.setattr(app, "register", register)
    system = OperatingSystem("debian", "12", "Debian 12", "6.1.0")
    monkeypatch.setattr(app, "test_connection", AsyncMock(return_value=system))

    key = str(lab.key_path)
    assert run("server", "add", "web1", "web1.internal", "--user", "scan", "--key", key) == code
    assert "SHA256:abc" in capsys.readouterr().out
    assert register.call_count == saved


@pytest.mark.skipif(sys.platform == "win32", reason="No POSIX permissions on Windows")
@pytest.mark.parametrize("mode", [0o640, 0o644])
def test_key_others_can_read_is_refused_before_connecting(app, run, capsys, lab, mode):
    """SRV-01: a key given by path is checked before the host key is read."""
    lab.key_path.chmod(mode)
    with lab.serving() as server:
        arguments = ["web1", server.address, "--port", str(server.port), "--user", "scan"]
        assert run("server", "add", *arguments, "--key", str(lab.key_path)) == 1
    assert "chmod 600" in capsys.readouterr().err
    assert lab.connections == 0
    assert app.servers.all() == []


def test_added_server_is_tested_at_once(app, run, monkeypatch, capsys, lab):
    """SRV-01, SRV-02: the administrator sees where to compare the key, then the test result."""
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    with lab.serving() as server:
        arguments = ["web1", server.address, "--port", str(server.port), "--user", "scan"]
        assert run("server", "add", *arguments, "--key", str(lab.key_path)) == 0
    out = capsys.readouterr().out
    assert f"Host key fingerprint: {lab.host_key.get_fingerprint('sha256')} (ssh-ed25519)" in out
    assert "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" in out
    assert out.endswith(
        "Registered web1\nConnected: Debian GNU/Linux 12 (bookworm), kernel 6.1.0-21-amd64\n"
    )
    assert app.servers.get("web1").host_key == lab.public_key


def test_new_server_is_asked_about_each_check_applied_to_all_servers(
    app, run, monkeypatch, capsys, lab
):
    """SRV-04: none applies to it on its own, and only those the administrator accepts do."""
    app.servers.add(Server("db1", "db1.internal", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA"))
    example = CheckExample(
        Status.VULNERABLE, Snapshot("example", datetime.now(UTC), facts={"sshd.port": 22})
    )
    # The second name is one saved before names had a rule.
    monkeypatch.setattr("agent.checks.check_store._NAME", re.compile(r".*", re.DOTALL))
    for name in ("ports", "telnet\x1b[2J"):
        app.checks.save(Check(name, "v", Author.MODEL), [example])
        seen = CheckResult("db1", name, Status.OK, version=1)
        app.checks.save_trial(CheckTrial(seen, collected_at=datetime.now(UTC)))
        app.checks.activate(name, 1)
    app.checks.save(Check("drafted", "v", Author.MODEL), [example])
    asked = []

    def answer(prompt):
        asked.append(prompt)
        return "no" if "telnet" in prompt else "yes"

    monkeypatch.setattr("builtins.input", answer)
    with lab.serving() as server:
        arguments = ["web1", server.address, "--port", str(server.port), "--user", "scan"]
        assert run("server", "add", *arguments, "--key", str(lab.key_path)) == 0
    assert asked[1:] == [
        "Check ports version 1 is applied to all servers. Apply it to web1 too? [yes/no] ",
        "Check telnet\\x1b[2J version 1 is applied to all servers. Apply it to web1 too? [yes/no] ",
    ]
    assert [c.name for c in app.checks.active_for("web1")] == ["ports"]
    assert "Applied ports version 1 to web1\n" in capsys.readouterr().out


def test_connection_test_says_why_it_failed(app, run, capsys, lab):
    lab.password_only = True
    with lab.serving() as server:
        app.register(server)
        assert run("server", "test", "web1") == 1
    assert capsys.readouterr().err == (
        "vuln-agent: Could not connect to web1: connection failed (the server did not accept the"
        " registered key). Fix it and run vuln-agent server test web1\n"
    )


APT_POLICY = """\
Package files:
 500 http://deb.debian.org/debian bookworm/main amd64 Packages
     release v=12.5,o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=amd64
 500 https://download.docker.com/linux/debian bookworm/stable amd64 Packages
     release o=Docker,a=bookworm,l=Docker CE,c=stable,b=amd64
Pinned packages:
#installed
openssh-server:
  Installed: 1:9.2p1-2+deb12u2
  Version table:
 *** 1:9.2p1-2+deb12u2 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
libc6:
  Installed: 2.36-9+deb12u7
  Version table:
 *** 2.36-9+deb12u7 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
docker-ce:
  Installed: 5:24.0.7-1
  Version table:
 *** 5:24.0.7-1 500
        500 https://download.docker.com/linux/debian bookworm/stable amd64 Packages
"""


def test_scan_reports_the_vulnerable_packages_of_a_server(app, run, capsys, lab, osv):
    """VUL-01 to VUL-04: packages and libraries are read over SSH and matched against OSV data.

    Libraries of every supported language: Python, npm, Ruby, PHP and .NET.

    CHK-07: what nothing here can check is listed apart and leaves the status as it is.
    """
    lab.answers[str(commands.list_dpkg_packages())] = (
        0,
        (
            "install ok installed\topenssh-server\t1:9.2p1-2+deb12u2\topenssh\t1:9.2p1-2+deb12u2\n"
            "install ok installed\tlibc6\t2.36-9+deb12u7\tglibc\t2.36-9+deb12u7\n"
            "install ok installed\tdocker-ce\t5:24.0.7-1\tdocker-ce\t5:24.0.7-1\n"
        ),
    )
    lab.answers[str(commands.list_apt_origins())] = (0, APT_POLICY)
    lab.answers[str(commands.list_unmanaged_software())] = (
        0,
        "unmanaged\t/opt/app\n",
    )
    lab.answers[str(commands.list_containers())] = (0, "runtime\t/var/lib/docker\n")
    site = "/opt/app/venv/lib/python3.11/site-packages"
    # The search roots every server starts with.
    roots = Server("x", "x", "x", Path("/x"), "x").library_roots
    searched = "".join(f"#searched\t{root}\n" for root in roots)
    lab.answers[str(commands.find_python_packages(roots))] = (
        0,
        f"{site}/requests-2.30.0.dist-info\n{searched}",
    )
    lodash = '{"name": "lodash", "version": "4.17.20"}'
    lab.answers[str(commands.find_npm_packages(roots))] = (
        0,
        f"\x1e/srv/web/node_modules/lodash/package.json\n{lodash}\n\x1e\n{searched}",
    )
    gems = "/srv/rails/vendor/bundle/ruby/3.2.0"
    lab.answers[str(commands.find_ruby_packages(roots))] = (
        0,
        f"{gems}/specifications/nokogiri-1.15.5-x86_64-linux.gemspec\n{searched}",
    )
    guzzle = '{"packages": [{"name": "guzzlehttp/guzzle", "version": "7.4.3"}]}'
    lab.answers[str(commands.find_php_packages(roots))] = (
        0,
        f"\x1e/var/www/shop/vendor/composer/installed.json\n{guzzle}\n\x1e\n{searched}",
    )
    json_net = '{"libraries": {"Newtonsoft.Json/12.0.3": {"type": "package"}}}'
    lab.answers[str(commands.find_dotnet_packages(roots))] = (
        0,
        f"\x1e/srv/api/Api.deps.json\n{json_net}\n\x1e\n{searched}",
    )
    gateway = "go\tgo1.21.3\npath\texample.com/gateway\ndep\tgolang.org/x/net\tv0.16.0"
    lab.answers[str(commands.find_programs(roots))] = (
        0,
        f"\x1e/opt/app/gateway\n{gateway}\n\x1e\n{searched}",
    )
    # A Spring Boot jar: the log4j-core jar in it is known by its name, and its groupId by the
    # one package in the data with its artifactId (#13).
    lab.answers[str(commands.find_known_programs(roots))] = (0, searched)
    shop, jar = "/srv/shop/shop.jar", "log4j-core-2.14.1.jar"
    lab.answers[str(commands.find_java_packages(roots))] = (
        0,
        f"{shop}\tjar\tBOOT-INF/lib/{jar}\n{shop}\tlisted\n{searched}",
    )
    fixed = "1:9.2p1-2+deb12u3"
    osv.add("Debian", osv.record("DEBIAN-CVE-2024-6387", "Debian:12", "openssh", fixed))
    osv.add("Go", osv.record("GHSA-4374-p667-p6c8", "Go", "golang.org/x/net", "0.17.0"))
    osv.add("Debian", osv.record("DEBIAN-CVE-2025-1", "Debian:12", "glibc", "2.36-9+deb12u4"))
    osv.add("PyPI", osv.record("GHSA-j8r2-6x86-q33q", "PyPI", "requests", "2.31.0", "2.3.0"))
    osv.add("npm", osv.record("GHSA-35jh-r3h4-6jhm", "npm", "lodash", "4.17.21"))
    osv.add("RubyGems", osv.record("GHSA-xc9x-jj77-9p9j", "RubyGems", "nokogiri", "1.15.6"))
    osv.add(
        "Packagist",
        osv.record("GHSA-w248-ffj2-4v5q", "Packagist", "guzzlehttp/guzzle", "7.4.4", "7.0.0"),
    )
    osv.add("NuGet", osv.record("GHSA-5crp-9r3c-p9vr", "NuGet", "Newtonsoft.Json", "13.0.1"))
    log4j = "org.apache.logging.log4j:log4j-core"
    log4shell = osv.record("GHSA-jfh8-c2jp-5v3q", "Maven", log4j, "2.15.0", "2.13.0")
    log4shell["affected"][0]["versions"] = [
        "2.13.0",
        "2.13.1",
        "2.13.2",
        "2.13.3",
        "2.14.0",
        "2.14.1",
    ]
    osv.add("Maven", log4shell)
    app.scanner.updater.client = OsvClient(osv.transport)
    with lab.serving() as server:
        app.register(server)
        assert run("scan", "web1") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("web1: vulnerable (snapshot taken ")
    assert lines[1:] == [
        "",
        "Vulnerable packages:",
        "  Debian:12 openssh 1:9.2p1-2+deb12u2",
        f"    fixed in {fixed}: DEBIAN-CVE-2024-6387",
        "  Go golang.org/x/net 0.16.0 in /opt/app/gateway",
        "    fixed in 0.17.0: GHSA-4374-p667-p6c8",
        f"  Maven org.apache.logging.log4j:log4j-core 2.14.1 in {shop}!/BOOT-INF/lib/{jar}",
        "    fixed in 2.15.0: GHSA-jfh8-c2jp-5v3q",
        "  NuGet Newtonsoft.Json 12.0.3 in /srv/api",
        "    fixed in 13.0.1: GHSA-5crp-9r3c-p9vr",
        "  Packagist guzzlehttp/guzzle 7.4.3 in /var/www/shop/vendor",
        "    fixed in 7.4.4: GHSA-w248-ffj2-4v5q",
        f"  PyPI requests 2.30.0 in {site}",
        "    fixed in 2.31.0: GHSA-j8r2-6x86-q33q",
        f"  RubyGems nokogiri 1.15.5 in {gems}",
        "    fixed in 1.15.6: GHSA-xc9x-jj77-9p9j",
        "  npm lodash 4.17.20 in /srv/web/node_modules",
        "    fixed in 4.17.21: GHSA-35jh-r3h4-6jhm",
        "",
        # Docker's docker-ce is matched against NVD instead (#108). Its feeds are empty here.
        "Checked against NVD: docker-ce 5:24.0.7-1",
        "  CVEs that NVD gives no product data for are not found.",
        "",
        "Not checked:",
        "  containers and images: Docker",
        "  software outside package managers: /opt/app",
    ]
    # Only commands from the list ran on the server (SEC-01).
    assert lab.commands == [
        str(commands.os_release()),
        str(commands.server_state()),
        str(commands.list_dpkg_packages()),
        str(commands.list_apt_origins()),
        str(commands.find_python_packages(roots)),
        str(commands.find_npm_packages(roots)),
        str(commands.find_ruby_packages(roots)),
        str(commands.find_php_packages(roots)),
        str(commands.find_dotnet_packages(roots)),
        str(commands.find_programs(roots)),
        str(commands.find_java_packages(roots)),
        str(commands.find_known_programs(roots)),
        str(commands.list_containers()),
        str(commands.list_unmanaged_software()),
    ]
    # Nothing about the server went to OSV (VUL-01).
    assert sorted(osv.paths()) == [
        "/Debian/all.zip",
        "/Go/all.zip",
        "/Maven/all.zip",
        "/NuGet/all.zip",
        "/Packagist/all.zip",
        "/PyPI/all.zip",
        "/RubyGems/all.zip",
        "/npm/all.zip",
    ]
    snapshot = app.snapshots.latest("web1")
    assert {p.name for p in snapshot.inventory.packages} == {
        "glibc",
        "golang.org/x/net",
        "guzzlehttp/guzzle",
        "lodash",
        "Newtonsoft.Json",
        "nokogiri",
        # The snapshot keeps what the server showed; the groupId is looked up at each match.
        "log4j-core",
        "openssh",
        "requests",
        "stdlib",
    }
    # The snapshot keeps what was not covered, so judging it again gives the same report.
    again = app.scanner.evaluator.evaluate(snapshot)
    # It keeps the versions of other repositories' packages too, so NVD judges it alike (#108).
    assert again.nvd_checked == ("docker-ce 5:24.0.7-1",)
    assert [item.subject for item in again.not_covered] == [
        "containers and images",
        "software outside package managers",
    ]


def test_scan_lists_what_an_administrator_suppressed_apart(app, run, capsys, lab, osv):
    """AGT-04: with the reason, the end and who did it. The server is still vulnerable."""
    lab.answers[str(commands.list_dpkg_packages())] = (
        0,
        "install ok installed\topenssh-server\t1:9.2p1-2+deb12u2\topenssh\t1:9.2p1-2+deb12u2\n",
    )
    fixed = "1:9.2p1-2+deb12u3"
    osv.add("Debian", osv.record("DEBIAN-CVE-2024-6387", "Debian:12", "openssh", fixed))
    app.scanner.updater.client = OsvClient(osv.transport)
    until = datetime.now(UTC) + timedelta(days=7)
    with lab.serving() as server:
        app.register(server)
        app.suppressions.suppress(
            SuppressionTarget.ADVISORY,
            "DEBIAN-CVE-2024-6387",
            "Only reachable from the office",
            until,
            actor=app.users.create_admin("jina").id,
        )
        assert run("scan", "web1") == 0
    text = capsys.readouterr().out
    assert text.startswith("web1: vulnerable (snapshot taken ")
    assert "Vulnerable packages:" not in text
    assert (
        "\nSuppressed by an administrator, still vulnerable:\n"
        f"  advisory DEBIAN-CVE-2024-6387 (until {until:%Y-%m-%d %H:%M} UTC, by jina):"
        " Only reachable from the office\n"
        f"    Debian:12 openssh 1:9.2p1-2+deb12u2: fixed in {fixed}\n"
    ) in text


def test_a_scan_runs_to_the_end_without_any_model_key(
    run, capsys, lab, osv, monkeypatch, tmp_path, database, empty_database
):
    """CHK-05: with no model key or model server set at all, the match ends with its report.

    Making a model fails here, so nothing on the way can lean on one (AGT-03).
    """
    _without_any_model(monkeypatch)
    _with_settings_only(monkeypatch, tmp_path)
    # Built only now, in the environment without keys.
    app = Application(tmp_path, database)
    monkeypatch.setattr(cli, "Application", lambda data, database: app)
    fixed = _vulnerable_openssh(app, lab, osv)
    with lab.serving() as server:
        app.register(server)
        assert run("scan", "web1") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("web1: vulnerable (snapshot taken ")
    assert lines[1:] == [
        "",
        "Vulnerable packages:",
        "  Debian:12 openssh 1:9.2p1-2+deb12u2",
        f"    fixed in {fixed}: DEBIAN-CVE-2024-6387",
    ]


def _vulnerable_openssh(app, lab, osv):
    """Make the lab a Debian server with an openssh that has a fix. Returns the fixed version."""
    app.scanner.updater.client = OsvClient(osv.transport)
    lab.answers[str(commands.list_dpkg_packages())] = (
        0,
        "install ok installed\topenssh-server\t1:9.2p1-2+deb12u2\topenssh\t1:9.2p1-2+deb12u2\n",
    )
    lab.answers[str(commands.list_apt_origins())] = (0, APT_POLICY)
    lab.answers[str(commands.list_unmanaged_software())] = (0, "")
    lab.answers[str(commands.list_containers())] = (0, "")
    roots = Server("x", "x", "x", Path("/x"), "x").library_roots
    searched = "".join(f"#searched\t{root}\n" for root in roots)
    for search in (
        commands.find_python_packages,
        commands.find_npm_packages,
        commands.find_ruby_packages,
        commands.find_php_packages,
        commands.find_dotnet_packages,
        commands.find_programs,
        commands.find_java_packages,
        commands.find_known_programs,
    ):
        lab.answers[str(search(roots))] = (0, searched)
    fixed = "1:9.2p1-2+deb12u3"
    osv.add("Debian", osv.record("DEBIAN-CVE-2024-6387", "Debian:12", "openssh", fixed))
    return fixed


def test_a_scheduled_scan_posts_its_results_in_the_main_conversation(
    app, run, lab, osv, monkeypatch, add_model
):
    """WEB-02: without a browser or a web server, with a model's summary apart from the verdicts."""
    call = {"name": ANSWER_TOOL, "args": {"summary": "Upgrade openssh."}, "id": "1"}
    monkeypatch.setenv("VULN_AGENT_TASK_MODEL", add_model("a", AIMessage("", tool_calls=[call])))
    monkeypatch.setattr(scheduled_scan, "send_all", AsyncMock(return_value=[Delivery("email")]))
    admin = app.users.create_admin("admin").id
    fixed = _vulnerable_openssh(app, lab, osv)
    with lab.serving() as server:
        app.register(server)
        # No channel: the chat alone tells the results (OPS-01).
        assert run("scheduled-scan") == 0
    scheduled_scan.send_all.assert_not_awaited()

    [posted] = app.main_conversations.results(app.main_conversations.of(admin))
    result = PostedResult.from_json(posted.content)
    [report] = result.reports
    assert report.server == "web1"
    assert [(f.advisory_id, f.fixed_version) for f in report.findings] == [
        ("DEBIAN-CVE-2024-6387", fixed)
    ]
    assert (result.summary, result.note) == ("Upgrade openssh.", "")
    assert (posted.provider, posted.model) == ("a", "model")
    sent = str([m.content for m in add_model.sent[0]])
    assert "DEBIAN-CVE-2024-6387" in sent
    for hidden in ("web1", "127.0.0.1", "1:9.2p1-2+deb12u2"):
        assert hidden not in sent


def test_a_scheduled_scan_tells_its_results_without_any_model_key(
    run, lab, osv, monkeypatch, tmp_path, database, empty_database
):
    """#66, #67: with no model key, model server or task model set, the scheduled scan ends and
    tells the match in the main conversation and the channels. Making a model fails here, so
    nothing on the way, the vulnerability classification included, can lean on one (AGT-03)."""
    _without_any_model(monkeypatch)
    _with_settings_only(monkeypatch, tmp_path)
    app = Application(tmp_path, database)
    monkeypatch.setattr(cli, "Application", lambda data, database: app)
    monkeypatch.setattr(scheduled_scan, "send_all", AsyncMock(return_value=[Delivery("email")]))
    admin = app.users.create_admin("admin").id
    _vulnerable_openssh(app, lab, osv)
    with lab.serving() as server:
        app.register(server)
        assert run("scheduled-scan", "--notify", "email") == 0

    [(channels, notification)] = [call.args for call in scheduled_scan.send_all.await_args_list]
    assert list(channels) == ["email"]
    assert "DEBIAN-CVE-2024-6387" in notification.body
    [posted] = app.main_conversations.results(app.main_conversations.of(admin))
    result = PostedResult.from_json(posted.content)
    [report] = result.reports
    assert [f.advisory_id for f in report.findings] == ["DEBIAN-CVE-2024-6387"]
    assert result.summary == ""
    assert result.note == "no model is set for automatic tasks (VULN_AGENT_TASK_MODEL)"
    assert posted.provider is None


def _with_settings_only(monkeypatch, tmp_path):
    """The two settings every command needs, so the test does not lean on a .env of the computer.

    Nothing connects to this address: the application is given the test's database.
    """
    monkeypatch.setenv("VULN_AGENT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("DATABASE_URL", "postgresql://nobody@127.0.0.1:1/none")


def _without_any_model(monkeypatch):
    """Unset every model key and model server, and make building a model fail."""
    for name in (
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GOOGLE_API_KEY",
        "OPENAI_COMPATIBLE_API_KEY",
        "OPENAI_COMPATIBLE_BASE_URL",
        "VULN_AGENT_TASK_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)
    assert available_providers() == []

    def no_model(*arguments, **options):
        raise AssertionError("a model was made")

    for provider in {type(provider) for provider in PROVIDERS.values()}:
        monkeypatch.setattr(provider, "create", no_model)


KEV_CATALOG = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}


@pytest.fixture
def kev(monkeypatch):
    """CISA's KEV list, served here: never downloaded from the internet in a test."""
    from agent import application
    from agent.advisories import KevClient

    answer = httpx.MockTransport(lambda request: httpx.Response(200, json=KEV_CATALOG))
    monkeypatch.setattr(application, "KevClient", lambda: KevClient(answer))


def test_classify_posts_one_result_from_one_model_run_to_every_recipient(
    app, run, lab, osv, monkeypatch, add_model, capsys, kev
):
    """AGT-05 steps 1-3 and 6 (#67): the new vulnerability is asked once, and the message code
    wrote goes to every user who receives results (WEB-02), not one model run each."""
    call = {"name": ANSWER_TOOL, "args": {"triage": "no_further_check"}, "id": "1"}
    monkeypatch.setenv("VULN_AGENT_TASK_MODEL", add_model("a", AIMessage("", tool_calls=[call])))
    monkeypatch.setenv("VULN_AGENT_NEW_SINCE", "2026-12-01")
    admin = app.users.create_admin("admin").id
    others = []
    for login in ("kim", "lee"):
        user = app.users.sign_up(login)
        app.users.approve(user.id, admin)
        others.append(user.id)
    _vulnerable_openssh(app, lab, osv)
    published = "2026-12-10T00:00:00Z"
    osv.add(
        "Debian",
        osv.record(
            "DEBIAN-CVE-2024-6387", "Debian:12", "openssh", "1:9.2p1-2+deb12u3", published=published
        ),
    )
    with lab.serving() as server:
        app.register(server)
        assert run("scan", "web1") == 0
    capsys.readouterr()
    assert run("classify") == 0
    out = capsys.readouterr().out
    assert "No further check needed (1)" in out
    assert "DEBIAN-CVE-2024-6387: web1 (Debian:12 openssh 1:9.2p1-2+deb12u2)" in out
    assert "The result was posted in the main conversations of 3 users." in out
    assert len(add_model.sent) == 1, "one model run for every recipient"
    results = []
    for user in (admin, *others):
        [posted] = app.main_conversations.results(app.main_conversations.of(user))
        results.append(PostedResult.from_json(posted.content))
        assert posted.provider is None, "no model wrote the message"
    assert len(set(results)) == 1
    assert "No further check needed (1)" in results[0].classification
    sent = str([m.content for m in add_model.sent[0]])
    assert "DEBIAN-CVE-2024-6387" in sent
    for hidden in ("web1", "127.0.0.1", "1:9.2p1-2+deb12u2"):
        assert hidden not in sent
    with app.database.transaction() as connection:
        rows = connection.execute("SELECT task, outcome FROM model_calls").fetchall()
        events = connection.execute("SELECT count(*) FROM advisory_events").fetchone()
    assert rows == [("classify", "answer")], "the task agent keeps its call (#124 (c))"
    assert events == (1,)


def test_what_needs_no_further_check_stays_in_the_report_and_the_alert(
    app, run, lab, osv, monkeypatch, add_model, capsys, kev
):
    """#64, AGT-04: the model's answer only tells whether a check is worth writing. It takes no
    finding away: ignoring one is an administrator's."""
    call = {"name": ANSWER_TOOL, "args": {"triage": "no_further_check"}, "id": "1"}
    monkeypatch.setenv("VULN_AGENT_TASK_MODEL", add_model("a", AIMessage("", tool_calls=[call])))
    monkeypatch.setenv("VULN_AGENT_NEW_SINCE", "2026-12-01")
    monkeypatch.setattr(scheduled_scan, "send_all", AsyncMock(return_value=[Delivery("email")]))
    admin = app.users.create_admin("admin").id
    fixed = _vulnerable_openssh(app, lab, osv)
    package = ("Debian:12", "openssh", fixed)
    osv.add(
        "Debian",
        osv.record("DEBIAN-CVE-2024-6387", *package, published="2026-12-10T00:00:00Z"),
    )
    with lab.serving() as server:
        app.register(server)
        assert run("scan", "web1") == 0
        before = capsys.readouterr().out
        assert "DEBIAN-CVE-2024-6387" in before
        assert run("classify") == 0
        assert "No further check needed (1)" in capsys.readouterr().out
        # The model of the scan's summary has no reply left, which takes nothing from the verdicts.
        assert run("scheduled-scan", "--notify", "email") == 0

    [(_, alert)] = [call.args for call in scheduled_scan.send_all.await_args_list]
    assert "DEBIAN-CVE-2024-6387" in alert.body
    posted = app.main_conversations.results(app.main_conversations.of(admin))
    [report] = PostedResult.from_json(posted[-1].content).reports
    assert [f.advisory_id for f in report.findings] == ["DEBIAN-CVE-2024-6387"]


def test_a_check_is_written_told_and_waits_for_an_administrator(
    app, run, lab, osv, monkeypatch, add_model, capsys, kev, interpreter
):
    """AGT-05, #52, from the vulnerability to a scheduled scan that uses the check. Nobody asks for
    it: the timer of the web process starts it."""

    def call(name, **args):
        return AIMessage("", tool_calls=[{"name": name, "args": args, "id": name}])

    source = '!fact("telnet.open")'
    replies = (
        call(ANSWER_TOOL, triage="check_needed", reason="Depends on telnet"),
        call("list_facts"),
        call(
            "write_check",
            source=source,
            vulnerable_example={"facts": {"telnet.open": False}},
            safe_example={"facts": {"telnet.open": True}},
            advisories=["DEBIAN-CVE-2024-6387"],
        ),
        call(ANSWER_TOOL, outcome="written", reason="Telnet decides"),
    )
    monkeypatch.setenv("VULN_AGENT_TASK_MODEL", add_model("a", *replies))
    admin = app.users.create_admin("admin").id
    app.facts.add(FactSpec("telnet.open", "tcp", "9", FactType.BOOLEAN, key="open"))
    _vulnerable_openssh(app, lab, osv)
    published = "2026-12-10T00:00:00Z"
    package = ("Debian:12", "openssh", "1:9.2p1-2+deb12u3")
    osv.add("Debian", osv.record("DEBIAN-CVE-2024-6387", *package, published=published))
    with lab.serving() as server:
        app.register(server)
        assert run("scan", "web1") == 0
    timer = app.classification_timer(date(2026, 12, 1), [], 24.0)
    asyncio.run(timer.run_if_due())

    # A draft, told in the chat without its verdict.
    name = "auto-DEBIAN-CVE-2024-6387"
    [posted] = app.main_conversations.results(app.main_conversations.of(admin))
    told = PostedResult.from_json(posted.content).classification
    assert f"Checks written (1), as drafts:\n- {name} version 1, for DEBIAN-CVE-2024-6387" in told
    assert "vulnerable" not in told.lower().replace("vulnerabilit", "")
    # The administrator sees what code made of the server, and no request to a model held it.
    capsys.readouterr()
    assert run("check", "show", name, "1") == 0
    assert "  web1: vulnerable on the snapshot of " in capsys.readouterr().out
    sent = "\n".join(str(message.content) for asked in add_model.sent for message in asked)
    for hidden in ("web1", "127.0.0.1", "1:9.2p1-2+deb12u2"):
        assert hidden not in sent
    with app.database.transaction() as connection:
        calls = connection.execute("SELECT task FROM model_calls ORDER BY at").fetchall()
        [(uses,)] = connection.execute("SELECT count(*) FROM classification_runs").fetchall()
    assert calls == [("classify",)] + [("write_check",)] * 3 and uses == 2

    def judged():
        [report] = asyncio.run(app.scheduled_scan.run(["console"], collect=False))
        return [(result.check, str(result.status)) for result in report.check_results]

    # It judges nothing before an administrator tried and activated it (SRV-04).
    assert judged() == []
    assert run("check", "activate", name, "1", "--all") == 1
    assert run("check", "try", name, "1", "--server", "web1") == 0
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    assert run("check", "activate", name, "1", "--all") == 0
    assert judged() == [(name, "vulnerable")]


def test_classify_does_not_run_beside_the_timer(app, run, monkeypatch, capsys, kev):
    """AGT-05: both would ask about the same vulnerabilities. The timer then waits its interval."""
    monkeypatch.setenv("VULN_AGENT_NEW_SINCE", "2026-12-01")
    app.users.create_admin("admin")
    with app.database.try_lock(CLASSIFY_LOCK):
        assert run("classify") == 1
    assert "being classified right now" in capsys.readouterr().err
    assert app.classification_runs.latest() is None
    assert run("classify") == 0
    assert app.classification_runs.latest().ended_at is not None
    wait = asyncio.run(app.classification_timer(date(2026, 12, 1), [], 24.0).run_if_due())
    assert 23 * 3600 < wait <= 24 * 3600


def test_classify_needs_the_date_after_which_vulnerabilities_are_new(app, run, capsys, kev):
    app.scanner.reevaluate = AsyncMock()
    assert run("classify") == 1
    assert "Set VULN_AGENT_NEW_SINCE" in capsys.readouterr().err
    app.scanner.reevaluate.assert_not_awaited()


def test_classify_refuses_a_date_it_cannot_read(app, run, monkeypatch, capsys, kev):
    monkeypatch.setenv("VULN_AGENT_NEW_SINCE", "December")
    assert run("classify") == 1
    assert "VULN_AGENT_NEW_SINCE must be a date" in capsys.readouterr().err


def test_classify_without_the_task_model_asks_nothing_and_says_so(
    app, run, monkeypatch, capsys, kev
):
    """MDL-04: no other model is used. Code still answers, and the result still goes out."""
    monkeypatch.setenv("VULN_AGENT_NEW_SINCE", "2026-12-01")
    app.users.create_admin("admin")
    assert run("classify") == 0
    out = capsys.readouterr().out
    assert out.startswith("VULN_AGENT_TASK_MODEL is not set, so no model is asked: code answers")
    assert "Classification after the vulnerability data was updated: 0 vulnerabilities." in out


def test_classify_tells_the_channels_and_the_limit(app, run, monkeypatch, capsys, kev):
    from agent.assistant import classification_job

    monkeypatch.setenv("VULN_AGENT_NEW_SINCE", "2026-12-01")
    monkeypatch.setenv("VULN_AGENT_CLASSIFY_LIMIT", "5")
    sender = AsyncMock(return_value=[Delivery("email")])
    monkeypatch.setattr(classification_job, "send_all", sender)
    made = []
    original = app.classification_job
    monkeypatch.setattr(
        app, "classification_job", lambda limit: made.append(limit) or original(limit)
    )
    assert run("classify", "--notify", "email") == 0
    assert made == [5]
    [(channels, notification), _] = sender.await_args
    assert channels == ["email"]
    assert notification.title == "New vulnerabilities classified"
    assert capsys.readouterr().out.endswith("The result was sent to email.\n")
    with pytest.raises(SystemExit):
        run("classify", "--notify", "fax")


def _closed_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# Each failure, as the report gives it (CHK-04): the subject, the reason and the agent's detail.
FAILURES = {
    "permission denied": "  Debian packages: permission denied (dpkg-query may not read the package "
    "database as the scan account)",
    "connection failed": "  web1: connection failed (the server refused the connection)",
    "timed out": "  web1: timed out (the command did not finish within 0.5 seconds)",
    "host key mismatch": "  web1: host key mismatch (the server presented a host key other than "
    "the registered one)",
}


@pytest.mark.parametrize("failure", list(FAILURES))
def test_a_scan_that_cannot_check_says_unknown_and_why(
    app, run, capsys, lab, osv, monkeypatch, failure
):
    """CHK-04: a missing permission, a failed connection, a time limit and another host key each
    make the server unknown, with the reason. Nothing is taken for a clean server, and the
    address is not shown (SEC-04)."""
    app.scanner.updater.client = OsvClient(osv.transport)
    lab.answers[str(commands.list_dpkg_packages())] = (
        2,
        "",
        (
            "dpkg-query: error: cannot open package info file '/var/lib/dpkg/status' for reading: "
            "Permission denied\n"
        ),
    )
    monkeypatch.setattr("agent.access.ssh_session.CONNECT_TIMEOUT_SECONDS", 5.0)
    monkeypatch.setattr("agent.access.commands.OS_RELEASE_TIMEOUT_SECONDS", 0.5)
    if failure == "timed out":
        lab.answers[str(commands.os_release())] = None
    with lab.serving() as server:
        if failure == "connection failed":
            server = replace(server, port=_closed_port())
        if failure == "host key mismatch":
            other = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh")
            server = replace(server, host_key=other.decode().strip())
        app.register(server)
        assert run("scan", "web1") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("web1: unknown (snapshot taken ")
    assert lines[1:3] == ["", "Could not check:"]
    assert FAILURES[failure] in lines[3:]
    assert "127.0.0.1" not in "\n".join(lines)
    snapshot = app.snapshots.latest("web1")
    assert UnknownReason(failure) in {u.reason for u in snapshot.inventory.unknowns}
    if failure == "host key mismatch":
        # The scan never logs in (SRV-02).
        assert lab.attempts == [] and lab.commands == []


def test_errors_are_printed_without_a_traceback(app, run, capsys):
    app.scanner.scan = AsyncMock(
        side_effect=UnknownError("web1", UnknownReason.CONNECTION_FAILED, "refused")
    )
    assert run("scan", "web1") == 1
    assert capsys.readouterr().err == "vuln-agent: Could not check web1: connection failed\n"


@pytest.mark.parametrize("value", ["", "data"])
def test_data_directory_must_be_absolute(run, monkeypatch, capsys, value):
    monkeypatch.setattr(cli, "load_dotenv", lambda path: None)
    monkeypatch.setenv("VULN_AGENT_DATA_DIR", value)
    assert run("server", "list") == 1
    assert "Set VULN_AGENT_DATA_DIR" in capsys.readouterr().err


def test_scheduled_scan_accepts_only_known_channels(app, run, capsys):
    app.scheduled_scan.run = AsyncMock(return_value=[])
    assert run("scheduled-scan", "--notify", "email", "--notify", "slack") == 0
    app.scheduled_scan.run.assert_awaited_once_with(["email", "slack"], collect=True)
    assert run("scheduled-scan") == 0
    app.scheduled_scan.run.assert_awaited_with([], collect=True)
    with pytest.raises(SystemExit):
        run("scheduled-scan", "--notify", "fax")


@pytest.mark.parametrize("admin", [False, True])
def test_a_scheduled_scan_nobody_would_hear_of_is_refused(app, run, capsys, admin):
    """OPS-01: no channel, and no administrator or one who stopped results (WEB-02), so nothing
    is scanned."""
    if admin:
        app.result_deliveries.choose(app.users.create_admin("admin").id, False)
    app.scanner.refresh = AsyncMock()
    assert run("scheduled-scan") == 1
    assert "Nobody would hear of the results" in capsys.readouterr().err
    app.scanner.refresh.assert_not_awaited()


def test_web_interface_listens_only_on_this_computer(app, run, monkeypatch):
    """WEB-01: others come through a proxy in front, and the page needs signing in."""
    configs = []

    async def serve(server):
        configs.append(server.config)

    monkeypatch.setattr(cli.uvicorn.Server, "serve", serve)
    assert run("web", "--port", "8123", "--allow-host", "abc-8123.devtunnels.ms") == 0
    [config] = configs
    assert (config.host, config.port) == ("127.0.0.1", 8123)
    # A proxy's name is accepted; it still listens only on this computer.
    client = TestClient(config.app, headers={"X-Vuln-Agent": "1"})
    proxied = {"Host": "abc-8123.devtunnels.ms"}
    assert client.get("/api/auth", headers=proxied).json() == {"production": True, "user": None}
    assert client.get("/api/models", headers=proxied).status_code == 401


def test_web_interface_stops_while_a_page_is_open(app, run, monkeypatch):
    """WEB-01: an open page listens for messages for as long as it is shown."""
    monkeypatch.setenv("VULN_AGENT_PRODUCTION", "false")
    monkeypatch.setattr(cli, "STOP_SECONDS", 0.2)
    app.users.create_admin("admin")
    really_serve = cli.uvicorn.Server.serve
    answers = []

    async def serve(server):
        serving = asyncio.create_task(really_serve(server))
        async with asyncio.timeout(20):
            while not server.started:
                await asyncio.sleep(0.01)
            port = server.servers[0].sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"GET /api/chat/main/events HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            writer.write(b"X-Vuln-Agent: 1\r\n\r\n")
            answers.append(await reader.readuntil(b"\r\n\r\n"))
            server.should_exit = True
            await serving
            writer.close()

    monkeypatch.setattr(cli.uvicorn.Server, "serve", serve)
    assert run("web", "--port", "0") == 0
    [answer] = answers
    assert answer.startswith(b"HTTP/1.1 200") and b"text/event-stream" in answer


@pytest.mark.parametrize("production", ["", "true", "false"])
def test_web_interface_needs_signing_in_unless_in_development(
    app, run, monkeypatch, capsys, production
):
    """WEB-01: unset means production. Development says so when it starts, and the page is the
    first administrator's without signing in."""
    monkeypatch.setenv("VULN_AGENT_PRODUCTION", production)
    configs = []

    async def serve(server):
        configs.append(server.config)

    monkeypatch.setattr(cli.uvicorn.Server, "serve", serve)
    app.users.create_admin("admin")
    assert run("web") == 0
    development = production == "false"
    assert ("Development mode" in capsys.readouterr().out) is development
    client = TestClient(configs[0].app, base_url="http://127.0.0.1")
    assert client.get("/api/models").status_code == (200 if development else 401)
    user = {"login": "admin", "admin": True} if development else None
    assert client.get("/api/auth").json() == {"production": not development, "user": user}


def test_development_mode_says_who_comes_through_an_allowed_name(app, run, monkeypatch, capsys):
    monkeypatch.setattr(cli.uvicorn.Server, "serve", AsyncMock())
    for production in ("true", "false"):
        monkeypatch.setenv("VULN_AGENT_PRODUCTION", production)
        assert run("web", "--allow-host", "agent.example") == 0
        said = "Whoever reaches it as agent.example is an administrator too"
        assert (said in capsys.readouterr().out) is (production == "false")


def test_web_interface_refuses_an_unknown_mode(app, run, monkeypatch, capsys):
    monkeypatch.setenv("VULN_AGENT_PRODUCTION", "dev")
    monkeypatch.setattr(cli.uvicorn.Server, "serve", AsyncMock())
    assert run("web") == 1
    assert "VULN_AGENT_PRODUCTION must be true or false" in capsys.readouterr().err


@pytest.mark.parametrize("admin", [False, True])
def test_web_interface_says_when_there_is_no_administrator(app, run, monkeypatch, capsys, admin):
    """WEB-01: nobody could sign in, or in development turns would not be recorded (#69)."""
    if admin:
        app.users.create_admin("admin")

    async def serve(server):
        pass

    monkeypatch.setattr(cli.uvicorn.Server, "serve", serve)
    assert run("web") == 0
    assert ("vuln-agent user create-admin LOGIN" in capsys.readouterr().out) is not admin


@pytest.mark.parametrize("admin", ["receiving", "stopped", None])
def test_web_interface_runs_the_scheduled_scan_without_channels(
    app, run, monkeypatch, capsys, admin
):
    """OPS-01, WEB-02: the main conversations tell the results. Without an approved user, or
    with users who all stopped them in the settings, the start says nobody would hear of them."""
    if admin:
        user = app.users.create_admin("admin").id
        app.result_deliveries.choose(user, admin == "receiving")
    # Waiting for approval, so not told.
    app.users.sign_up("kim")
    monkeypatch.setattr(cli.uvicorn.Server, "serve", AsyncMock())
    app.scan_timer = Mock(return_value=Mock(run_forever=AsyncMock()))
    assert run("web") == 0
    app.scan_timer.assert_called_once_with([], 3.0)
    out = capsys.readouterr().out
    told = admin == "receiving"
    assert ("They post their results in the main conversation of 1 user." in out) is told
    assert ("Scheduled scans have nobody to tell" in out) is not told


def test_web_interface_runs_the_scheduled_scan_while_it_serves(app, run, monkeypatch, capsys):
    """OPS-01: every 3 hours unless set, in the web process, stopped with it."""
    monkeypatch.setenv("VULN_AGENT_SCAN_NOTIFY", "console")
    monkeypatch.setenv("VULN_AGENT_SCAN_HOURS", "0.5")
    states = []

    async def forever():
        states.append("running")
        try:
            await asyncio.Event().wait()
        finally:
            states.append("stopped")

    async def serve(server):
        await asyncio.sleep(0)
        states.append("serving")

    monkeypatch.setattr(cli.uvicorn.Server, "serve", serve)
    app.scan_timer = Mock(return_value=Mock(run_forever=forever))
    assert run("web") == 0
    app.scan_timer.assert_called_once_with(["console"], 0.5)
    assert states == ["running", "serving", "stopped"]
    # No administrator: only the channel tells.
    assert "every 0.5 hours. They tell: console." in capsys.readouterr().out


@pytest.mark.parametrize("unset", [None, "VULN_AGENT_TASK_MODEL", "VULN_AGENT_NEW_SINCE"])
def test_web_interface_classifies_every_day_once_a_model_and_a_date_are_set(
    app, run, monkeypatch, capsys, unset
):
    """AGT-05, 2026-12-21: until then it does not run, and the start says what to set."""
    values = {"VULN_AGENT_TASK_MODEL": "anthropic:x", "VULN_AGENT_NEW_SINCE": "2026-12-01"}
    for name, value in values.items():
        if name != unset:
            monkeypatch.setenv(name, value)
    monkeypatch.setenv("VULN_AGENT_SCAN_NOTIFY", "console")
    monkeypatch.setattr(cli.uvicorn.Server, "serve", AsyncMock())
    app.scan_timer = Mock(return_value=Mock(run_forever=AsyncMock()))
    app.classification_timer = Mock(return_value=Mock(run_forever=AsyncMock()))
    assert run("web") == 0
    out = capsys.readouterr().out
    app.scan_timer.assert_called_once()
    if unset:
        app.classification_timer.assert_not_called()
        assert f"New vulnerabilities are not classified automatically: set {unset}." in out
    else:
        app.classification_timer.assert_called_once_with(date(2026, 12, 1), ["console"], 24.0)
        assert "published after 2026-12-01 are classified every 24 hours" in out


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("VULN_AGENT_CLASSIFY_HOURS", "0"),
        ("VULN_AGENT_CLASSIFY_LIMIT", "0"),
        ("VULN_AGENT_CHECK_LIMIT", "many"),
        ("VULN_AGENT_CLASSIFY_TOKENS", "0"),
    ],
)
def test_web_interface_refuses_limits_it_cannot_use(app, run, monkeypatch, capsys, name, value):
    monkeypatch.setenv(name, value)
    serve = AsyncMock()
    monkeypatch.setattr(cli.uvicorn.Server, "serve", serve)
    assert run("web") == 1
    serve.assert_not_awaited()
    assert name in capsys.readouterr().err


@pytest.mark.parametrize(
    ("channels", "said"),
    [("pager", "unknown channel: pager"), ("email", "Set SMTP_HOST")],
)
def test_web_interface_refuses_channels_it_cannot_use(
    app, run, monkeypatch, capsys, channels, said
):
    """Rather than a scan finding something hours later that it cannot tell."""
    monkeypatch.setenv("VULN_AGENT_SCAN_NOTIFY", channels)
    serve = AsyncMock()
    monkeypatch.setattr(cli.uvicorn.Server, "serve", serve)
    assert run("web") == 1
    serve.assert_not_awaited()
    assert said in capsys.readouterr().err


def test_web_interface_keeps_conversations_in_the_database(app, run, monkeypatch):
    """#46: they survive a restart. The checkpointer is open while the server runs, then closed.

    On Windows the loop is a SelectorEventLoop, as psycopg cannot run async on the default one.
    """
    # Listed without signing in, as the development page does.
    monkeypatch.setenv("VULN_AGENT_PRODUCTION", "false")
    given = []
    listed = []
    create_app = cli.create_app

    def create(*args, **kwargs):
        given.append(kwargs["checkpointer"])
        return create_app(*args, **kwargs)

    async def serve(server):
        [checkpointer] = given
        assert isinstance(asyncio.get_running_loop(), asyncio.SelectorEventLoop)
        saved = empty_checkpoint()
        saved["channel_values"] = {"messages": [HumanMessage("Is web1 up?")]}
        saved["channel_versions"] = {"messages": 1}
        config = {"configurable": {"thread_id": "t1", "checkpoint_ns": ""}}
        await checkpointer.aput(config, saved, {}, {"messages": 1})
        transport = httpx.ASGITransport(app=server.config.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            response = await client.get("/api/chat", headers={"X-Vuln-Agent": "1"})
        listed.extend((c["thread_id"], c["title"]) for c in response.json())

    monkeypatch.setattr(cli, "create_app", create)
    monkeypatch.setattr(cli.uvicorn.Server, "serve", serve)
    assert run("web") == 0
    assert listed == [("t1", "Is web1 up?")]
    [checkpointer] = given
    assert isinstance(checkpointer, PostgresCheckpointer)
    assert checkpointer.conn.closed


def test_advisories_only_does_not_collect(app, run):
    app.scheduled_scan.run = AsyncMock(return_value=[])
    assert run("scheduled-scan", "--notify", "email", "--advisories-only") == 0
    app.scheduled_scan.run.assert_awaited_once_with(["email"], collect=False)


SEEN = CheckTrial(
    CheckResult("db1", "ports", Status.VULNERABLE, version=2),
    applies=False,
    collected_at=datetime(2026, 12, 21, 5, 6, tzinfo=UTC),
)


@pytest.fixture
def checks(app, monkeypatch):
    store = create_autospec(CheckStore, instance=True)
    store.get.side_effect = lambda name, version: Check(
        name, f'version {version} "\u0430"\n\x1b[2Jdone', Author.MODEL, version
    )
    store.in_use_before.side_effect = lambda name, version: store.get(name, 1)
    store.activation.return_value = Activation(ActivationState.ACTIVE, ("db1",))
    snapshot = Snapshot("example", datetime.now(UTC), facts={"sshd.port": 22, "shadow.mode": 0o640})
    store.examples.return_value = [CheckExample(Status.VULNERABLE, snapshot)]
    store.trials.return_value = [SEEN]
    store.needs_trial.return_value = False
    monkeypatch.setattr(app, "checks", store)
    mode = FactSpec("shadow.mode", "file", "/etc/shadow", FactType.NUMBER, key="mode")
    monkeypatch.setattr(app.facts, "all", lambda: [mode])
    return store


@pytest.mark.parametrize(
    ("arguments", "server"), [(["--all"], None), (["--server", "web1"], "web1")]
)
def test_check_is_activated_on_all_servers_or_one(
    app, run, monkeypatch, capsys, checks, arguments, server
):
    """SRV-04: the check is shown first, and a server must be registered to be named."""
    get = create_autospec(app.servers.get)
    get.side_effect = lambda name: Server(name, f"{name}.internal", "scan", Path("/key"), "key")
    monkeypatch.setattr(app.servers, "get", get)
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")

    assert run("check", "activate", "ports", "2", *arguments) == 0
    checks.activate.assert_called_once_with("ports", 2, server)
    assert get.call_count == (server is not None)
    shown = capsys.readouterr().out
    assert "Changes from version 1, in use on db1:" in shown
    assert "line 1: \u0430 (U+0430 CYRILLIC SMALL LETTER A)" in shown
    # Permission bits are shown in octal, as people read them (2026-12-19).
    assert "vulnerable: sshd.port=22, shadow.mode=0o640" in shown
    # Text the model wrote cannot drive the terminal (SEC-06).
    assert "\x1b" not in shown and "\\x1b[2Jdone" in shown


def test_check_that_replaces_none_says_so(run, capsys, checks):
    checks.in_use_before.side_effect = None
    checks.in_use_before.return_value = None
    assert run("check", "show", "ports", "3") == 0
    shown = capsys.readouterr().out
    assert "No older version is in use" in shown and "Changes from" not in shown


def test_check_is_shown_with_where_it_runs(run, capsys, checks):
    """CHK-03, SRV-04: a version that drops its vulnerabilities would run on patched servers."""
    old = Check("ports", "v1", Author.MODEL, 1, ("CVE-2024-1086", "CVE-2024-6387"))
    checks.in_use_before.side_effect = lambda name, version: old
    assert run("check", "show", "ports", "3") == 0
    shown = capsys.readouterr().out
    assert "\nRuns on every server it is active on, patched ones too\n" in shown
    only = "runs only where matching finds CVE-2024-1086 or CVE-2024-6387"
    assert f"\n  Version 1 {only}\n" in shown


def test_verdicts_seen_are_shown_before_activating(run, capsys, checks):
    """SRV-04, CHK-03: with the snapshot's time, and that it would not run there."""
    assert run("check", "show", "ports", "2") == 0
    assert (
        "\nVerdicts on servers:\n"
        "  db1: vulnerable on the snapshot of 2026-12-21 05:06 UTC but matching finds none of its"
        " vulnerabilities there, so it would not run\n"
    ) in capsys.readouterr().out
    # One code ran does not count, and says so (AGT-05).
    checks.trials.return_value = [replace(SEEN, applies=True, by_code=True)]
    assert run("check", "show", "ports", "2") == 0
    assert "05:06 UTC (run by code when it was written)\n" in capsys.readouterr().out
    checks.trials.return_value = []
    assert run("check", "show", "ports", "2") == 0
    assert capsys.readouterr().out.endswith("\nNot tried on any server\n")


def test_check_nobody_tried_is_not_activated(run, monkeypatch, capsys, checks):
    """SRV-04: told before the question is asked, with what to run."""
    checks.needs_trial.return_value = True
    monkeypatch.setattr("builtins.input", Mock(side_effect=AssertionError("asked")))
    assert run("check", "activate", "ports", "2", "--all") == 1
    assert "vuln-agent check try ports 2 --server NAME" in capsys.readouterr().err
    checks.activate.assert_not_called()


def test_trial_of_a_check_is_kept_only_if_it_ran(app, run, monkeypatch, capsys, checks):
    """SRV-04: a run that judged nothing does not count as having seen it."""
    trial = create_autospec(app.scanner.try_check, return_value=SEEN)
    monkeypatch.setattr(app.scanner, "try_check", trial)
    checks.save_trial.side_effect = lambda seen, actor: seen
    assert run("check", "try", "ports", "2", "--server", "db1") == 0
    assert capsys.readouterr().out.startswith("db1: vulnerable on the snapshot of 2026-12-21")
    checks.save_trial.assert_called_once_with(SEEN, actor=None)

    unknown = Unknown("snapshot", UnknownReason.NOT_COLLECTED)
    trial.return_value = CheckTrial(CheckResult("db1", "ports", Status.UNKNOWN, unknown=unknown))
    assert run("check", "try", "ports", "2", "--server", "db1") == 1
    shown = capsys.readouterr()
    assert shown.out == "db1: unknown because of snapshot (not collected)\n"
    assert "does not count" in shown.err
    checks.save_trial.assert_called_once()


def test_activation_is_confirmed(run, monkeypatch, capsys, checks):
    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    assert run("check", "activate", "ports", "2", "--all") == 1
    checks.activate.assert_not_called()
    assert "not confirmed" in capsys.readouterr().err


def test_activation_needs_a_scope(run):
    for arguments in ([], ["--all", "--server", "web1"]):
        with pytest.raises(SystemExit):
            run("check", "activate", "ports", "2", *arguments)


def test_facts_are_listed_with_everything_the_administrator_decides_on(
    app, run, monkeypatch, capsys
):
    """CHK-06: proposals show their key, reason and whether the file is secret."""
    facts = create_autospec(FactCatalog, instance=True)
    facts.all.return_value = []
    facts.proposals.return_value = [
        FactSpec(
            "app.password",
            "file",
            "/srv/app/.env",
            FactType.TEXT,
            key="DB_PASSWORD",
            reason="needed\x1b]0;x",
        )
    ]
    monkeypatch.setattr(app, "facts", facts)

    assert run("fact", "list") == 0
    shown = capsys.readouterr().out
    assert "key=DB_PASSWORD" in shown and "secret" in shown
    assert "\x1b" not in shown

    assert run("fact", "accept", "app.password", "--root") == 0
    facts.accept.assert_called_once_with("app.password", root=True)


def test_a_setting_of_sshd_is_not_accepted_without_root(app, run, capsys):
    """SRV-05: it would never be read, and an accepted fact cannot be changed."""
    app.facts.propose(FactSpec("sshd.log_level", "sshd", "", FactType.TEXT, "loglevel", reason="r"))
    assert run("fact", "accept", "sshd.log_level") == 1
    assert "without --root it would never be read" in capsys.readouterr().err
    assert run("fact", "accept", "sshd.log_level", "--root") == 0
    assert app.facts.get("sshd.log_level").root


def test_sudo_rules_name_the_catalogs_files_and_connect_nowhere(app, run, monkeypatch, capsys):
    """SRV-05: printed for the administrator to put on the server; nothing is installed."""
    facts = create_autospec(FactCatalog, instance=True)
    facts.all.return_value = [
        FactSpec("etc.shadow.mode", "file", "/etc/shadow", FactType.NUMBER, "mode"),
        FactSpec("vsftpd.running", "service", "vsftpd", FactType.BOOLEAN, "running"),
    ]
    monkeypatch.setattr(app, "facts", facts)
    server = Server("web1", "192.0.2.10", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")
    monkeypatch.setattr(app.servers, "get", lambda name: server)

    assert run("sudo-rules", "web1") == 0
    shown = capsys.readouterr().out
    assert shown == render_sudo_rules(server, ["/etc/shadow"])
    assert "-- /etc/shadow\n" in shown and "vsftpd" not in shown
    assert "192.0.2.10" not in shown


def test_database_is_upgraded_with_the_owner_and_partitions_made_as_the_app(
    app, run, monkeypatch, capsys, postgres
):
    monkeypatch.setenv("DATABASE_OWNER_URL", postgres.owner_url)
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    monkeypatch.setenv("DATABASE_APP_ROLE", postgres.app_role)
    assert run("db", "upgrade") == 0
    shown = capsys.readouterr().out
    assert shown.startswith("The database is up to date. Created ")
    assert "moved 0 older than 12 months to the archive schema" in shown


def test_database_upgrade_archives_old_months_as_the_owner_keeping_latest_snapshots(
    app, run, monkeypatch, capsys, postgres
):
    """The months of servers' latest snapshots stay, so they can be judged again (#120)."""
    monkeypatch.setenv("DATABASE_OWNER_URL", postgres.owner_url)
    monkeypatch.setenv("DATABASE_APP_ROLE", postgres.app_role)
    month = date(2025, 1, 1)
    monkeypatch.setattr(app.snapshots, "latest_months", lambda: {month})
    archive = Mock(return_value=3)
    monkeypatch.setattr(cli, "archive_partitions", archive)
    assert run("db", "upgrade") == 0
    archive.assert_called_once_with(postgres.owner_url, keep={"snapshots": {month}})
    assert "moved 3 older than 12 months to the archive schema" in capsys.readouterr().out


def test_unset_database_settings_are_named(app, run, capsys):
    assert run("db", "upgrade") == 1
    assert capsys.readouterr().err.startswith("vuln-agent: Set DATABASE_OWNER_URL to ")


def test_first_administrator_is_made_once_from_the_command_line(app, run, capsys):
    assert run("user", "create-admin", "admin") == 0
    assert run("user", "create-admin", "second") == 1
    assert "An administrator exists" in capsys.readouterr().err
    assert run("user", "list") == 0
    assert capsys.readouterr().out == "admin  admin  approved\n"


def test_the_command_line_gives_one_time_setup_codes(app, run, capsys):
    """WEB-01: the first administrator, and a user locked out, set up with a code from here."""
    assert run("user", "create-admin", "admin") == 0
    [first] = re.findall(r"^  (\S+)$", capsys.readouterr().out, re.MULTILINE)
    admin = app.users.find("admin")
    assert app.authenticator.credentials.setup_code(admin.id, first) is not None
    assert run("user", "setup-code", "admin") == 0
    [latest] = re.findall(r"^  (\S+)$", capsys.readouterr().out, re.MULTILINE)
    assert app.authenticator.credentials.setup_code(admin.id, first) is None
    assert app.authenticator.credentials.setup_code(admin.id, latest) is not None
    assert run("user", "setup-code", "nobody") == 1
    assert "There is no user 'nobody'" in capsys.readouterr().err


def test_remembered_settings_are_listed_and_cleared(app, run, capsys):
    """#47: the administrator can see and clear what is remembered of a user."""
    kim = app.users.sign_up("kim")
    assert run("memory", "list", "--user", "kim") == 0
    assert capsys.readouterr().out == "kim has no saved answer settings.\n"
    app.preferences.set(kim.id, "language", "ko")
    app.preferences.set(kim.id, "detail", "short")
    assert run("memory", "list", "--user", "kim") == 0
    assert capsys.readouterr().out == "detail=short\nlanguage=ko\n"
    assert run("memory", "clear", "--user", "kim") == 0
    assert app.preferences.get(kim.id) == {}
    assert run("memory", "list", "--user", "nobody") == 1
    assert "There is no user 'nobody'" in capsys.readouterr().err


@pytest.fixture
def remediation(app, monkeypatch):
    """One unresolved vulnerability on web1, the only registered server."""
    impact = Impact(
        "CVE-2024-6387",
        (
            ServerImpact(
                "web1",
                "Debian:12",
                "openssh",
                "1:9.2p1-2+deb12u2",
                FixStatus.AVAILABLE,
                "1:9.2p1-2+deb12u3",
                None,
                Restart.SERVICES,
            ),
        ),
    )
    monkeypatch.setattr(app.remediation.impacts, "analyze", lambda server=None: [impact])

    def get(name):
        if name != "web1":
            raise ServerError(f"No server is registered as {name}")
        return Server(name, "10.0.0.5", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")

    monkeypatch.setattr(app.servers, "get", get)
    return impact


def test_impact_and_runbook_are_printed(app, run, capsys, remediation, monkeypatch):
    monkeypatch.delenv("VULN_AGENT_TASK_MODEL", raising=False)
    assert run("impact", "CVE-2024-6387") == 0
    impact = capsys.readouterr().out
    assert impact.startswith("CVE-2024-6387 (vulnerability): 1 server(s)")
    assert "- web1: Debian:12 openssh 1:9.2p1-2+deb12u2 -> 1:9.2p1-2+deb12u3" in impact

    assert run("runbook", "CVE-2024-6387", "web1") == 0
    runbook = capsys.readouterr().out
    assert runbook.startswith("# CVE-2024-6387 on web1\n")
    assert "sudo apt-get install --only-upgrade" in runbook
    assert "None: not asked for." in runbook
    assert "10.0.0.5" not in impact + runbook


def test_runbook_is_explained_only_when_asked(app, run, capsys, remediation, monkeypatch):
    monkeypatch.delenv("VULN_AGENT_TASK_MODEL", raising=False)
    assert run("runbook", "CVE-2024-6387", "--explain") == 0
    assert "None: no model is set for explanations" in capsys.readouterr().out


def test_runbook_of_an_unregistered_server_is_refused(app, run, capsys, remediation):
    assert run("runbook", "CVE-2024-6387", "10.0.0.9") == 1
    assert capsys.readouterr().err == "vuln-agent: No server is registered as 10.0.0.9\n"


def test_unknown_vulnerability_is_said_plainly(app, run, capsys, remediation):
    assert run("impact", "CVE-2000-0001") == 1
    assert capsys.readouterr().err == (
        "vuln-agent: No registered server has CVE-2000-0001 unresolved\n"
    )


def test_a_bug_in_a_lookup_is_not_shown_as_a_refusal(app, run, remediation, monkeypatch):
    monkeypatch.setattr(app.remediation, "impact", Mock(side_effect=KeyError("x")))
    with pytest.raises(KeyError):
        run("impact", "CVE-2024-6387")


def test_nvd_update_tells_what_it_kept_and_the_source(app, run, capsys, monkeypatch):
    monkeypatch.setattr(app.nvd_updater, "update", AsyncMock(return_value=["2026", "modified"]))
    monkeypatch.setattr(app.nvd, "count", lambda: 3)
    assert run("nvd", "update") == 0
    out = capsys.readouterr().out
    assert "downloaded 2 files, and 3 CVEs with an application CPE are kept" in out
    assert "not endorsed or certified by the NVD" in out


def test_nvd_update_failure_is_printed_without_a_traceback(app, run, capsys, monkeypatch):
    failure = AdvisoryError("Could not download the NVD modified data: HTTP 503")
    monkeypatch.setattr(app.nvd_updater, "update", AsyncMock(side_effect=failure))
    assert run("nvd", "update") == 1
    assert capsys.readouterr().err == f"vuln-agent: {failure}\n"
