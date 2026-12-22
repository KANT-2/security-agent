"""Libraries in folders the scan account cannot read, found by name through a sudo rule (#5).

Nothing runs as root: `sudo` is a stand-in here that opens the folder, runs the rule's own find, and
closes the folder again."""

import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import NO_RULE, CommandResult, OperatingSystem, RootReader, SshSession, Target
from agent.packages import COLLECTORS, library_names_request
from agent.results import UnknownError, UnknownReason

DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")


def libraries(home):
    (home / "venv/site-packages/requests-2.31.0.dist-info").mkdir(parents=True)
    gems = home / "gems/3.2.0/specifications"
    gems.mkdir(parents=True)
    (gems / "rack-2.2.8.gemspec").write_text("# stub\n")


@pytest.fixture
def home(tmp_path):
    """A search place with alice's closed folder, a readable one, and a link out of alice's."""
    root = tmp_path / "home"
    libraries(root / "alice")
    (tmp_path / "elsewhere/secret-1.0.dist-info").mkdir(parents=True)
    (root / "alice/link").symlink_to(tmp_path / "elsewhere")
    (root / "bob/flask-3.0.0.dist-info").mkdir(parents=True)
    (root / "alice").chmod(0)
    yield root
    (root / "alice").chmod(0o755)


def collect(openssh, root, answer, name="python"):
    server = openssh.server(library_roots=(str(root),))

    async def run():
        async with SshSession(server) as session:
            reader = create_autospec(RootReader, instance=True)

            async def as_root(request, command):
                assert request == library_names_request(server.name)
                return await answer(session, command)

            reader.run.side_effect = as_root
            return await COLLECTORS[name].collect(Target(server, session, reader), DEBIAN)

    return asyncio.run(run())


def allowed(root):
    async def answer(session, command):
        (root / "alice").chmod(0o755)
        try:
            process = await asyncio.create_subprocess_exec(
                *command.sudo,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={"LC_ALL": "C"},
            )
            stdout, stderr = await process.communicate()
        finally:
            (root / "alice").chmod(0)
        return CommandResult(process.returncode, stdout.decode(), stderr.decode())

    return answer


def names(inventory):
    return {(package.name, package.version) for package in inventory.packages}


def test_names_in_closed_folders_are_found_as_root(openssh, home):
    inventory = collect(openssh, home, allowed(home))
    # Not what a link leads to.
    assert names(inventory) == {("requests", "2.31.0"), ("flask", "3.0.0")}
    assert inventory.unknowns == ()
    gems = collect(openssh, home, allowed(home), "ruby")
    assert names(gems) == {("rack", "2.2.8")}
    assert gems.unknowns == ()


def test_without_leave_the_folder_stays_unknown(openssh, home):
    async def refused(*_):
        raise UnknownError("library names", UnknownReason.ROOT_REQUIRED, NO_RULE)

    inventory = collect(openssh, home, refused)
    assert names(inventory) == {("flask", "3.0.0")}
    [unknown] = inventory.unknowns
    assert unknown.reason is UnknownReason.PERMISSION_DENIED
    assert f"{home}/alice" in unknown.detail


@pytest.mark.parametrize(
    "result",
    [
        CommandResult(1, "", "find: unknown predicate"),
        CommandResult(124, "", ""),
        CommandResult(1, "", "find: '{home}/alice/.gvfs': Permission denied\n"),
    ],
)
def test_what_root_could_not_look_into_stays_unknown(openssh, home, result):
    """CHK-04: such as a drive one user mounted, which even root may not enter."""

    async def failed(*_):
        return CommandResult(result.exit_code, "", result.stderr.replace("{home}", str(home)))

    [unknown] = collect(openssh, home, failed).unknowns
    assert unknown.reason is UnknownReason.PERMISSION_DENIED
    assert f"{home}/alice" in unknown.detail


def test_a_name_with_a_line_break_is_counted_and_not_kept(openssh, home):
    """SEC-06: whoever owns the folder names what is in it."""

    async def odd(*_):
        path = f"{home}/alice/x\n{home}/bob/forged-9.dist-info"
        return CommandResult(0, f"{path}\0", "")

    inventory = collect(openssh, home, odd)
    assert names(inventory) == {("flask", "3.0.0")}
    [unknown] = inventory.unknowns
    assert unknown.reason is UnknownReason.INCOMPLETE


def test_root_is_not_used_when_everything_could_be_read(openssh, home):
    (home / "alice").chmod(0o755)

    async def never(*_):
        raise AssertionError("root was used")

    assert collect(openssh, home, never).unknowns == ()
