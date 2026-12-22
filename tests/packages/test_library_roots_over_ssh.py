"""Library roots that are links, or that the scan account cannot reach (#238), searched on the
OpenSSH test server."""

import asyncio
import json
from unittest.mock import create_autospec

import pytest

from agent.access import OperatingSystem, RootReader, SshSession, Target
from agent.packages import COLLECTORS
from agent.results import UnknownError, UnknownReason

DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
SEARCHES = ("python", "npm", "ruby", "php", "dotnet", "programs", "java", "hand_installed")


def no_root():
    """A server without the sudo rule for looking into folders the scan account cannot read."""
    reader = create_autospec(RootReader, instance=True)
    reader.run.side_effect = UnknownError(
        "library names", UnknownReason.ROOT_REQUIRED, "no sudo rule"
    )
    return reader


def libraries(root):
    """One package for each language whose files are text."""
    (root / "venv/site-packages/requests-2.31.0.dist-info").mkdir(parents=True)
    lodash = root / "web/node_modules/lodash"
    lodash.mkdir(parents=True)
    (lodash / "package.json").write_text('{"name": "lodash", "version": "4.17.20"}')
    gems = root / "ruby/3.2.0/specifications"
    gems.mkdir(parents=True)
    (gems / "rack-2.2.8.gemspec").write_text("# stub\n")
    composer = root / "shop/vendor/composer"
    composer.mkdir(parents=True)
    (composer / "installed.json").write_text('[{"name": "monolog/monolog", "version": "1.25.1"}]')
    library = {"Newtonsoft.Json/12.0.3": {"type": "package"}}
    (root / "Api.deps.json").write_text(json.dumps({"libraries": library}))


def collect(openssh, roots, names=SEARCHES):
    server = openssh.server(library_roots=tuple(str(root) for root in roots))

    async def run():
        async with SshSession(server) as session:
            target = Target(server, session, no_root())
            return [await COLLECTORS[name].collect(target, DEBIAN) for name in names]

    return asyncio.run(run())


def test_a_root_that_is_a_link_is_searched_where_it_leads(openssh, tmp_path):
    disk = tmp_path / "disk 2/home"
    libraries(disk)
    link = tmp_path / "home"
    link.symlink_to(tmp_path / "second")
    (tmp_path / "second").symlink_to("disk 2/home")
    linked, direct = collect(openssh, [link]), collect(openssh, [disk])
    assert linked == direct
    assert [len(inventory.packages) for inventory in linked] == [1, 1, 1, 1, 1, 0, 0, 0]
    assert all(inventory.unknowns == () for inventory in linked)
    assert all(
        package.location.startswith(str(disk))
        for inventory in linked
        for package in inventory.packages
    )


@pytest.mark.parametrize("through_link", [False, True])
def test_a_root_the_scan_account_cannot_reach_is_unknown(openssh, tmp_path, through_link):
    closed = tmp_path / "closed"
    libraries(closed / "app")
    root = closed / "app"
    if through_link:
        root = tmp_path / "link"
        root.symlink_to(closed / "app")
    closed.chmod(0o000)
    try:
        inventories = collect(openssh, [root])
    finally:
        closed.chmod(0o700)
    for inventory in inventories:
        assert inventory.packages == ()
        [unknown] = inventory.unknowns
        assert unknown.reason is UnknownReason.PERMISSION_DENIED
        assert f"may not read {root}, so" in unknown.detail


def test_a_missing_root_is_no_problem(openssh, tmp_path):
    (tmp_path / "gone").symlink_to(tmp_path / "nowhere")
    roots = [tmp_path / "missing", tmp_path / "gone"]
    for inventory in collect(openssh, roots):
        assert (inventory.packages, inventory.unknowns) == ((), ())


def test_a_link_in_a_circle_is_unknown(openssh, tmp_path):
    root = tmp_path / "circle"
    root.symlink_to(root)
    [inventory] = collect(openssh, [root], ["python"])
    [unknown] = inventory.unknowns
    assert unknown.reason is UnknownReason.INCOMPLETE
    assert "find failed" in unknown.detail


@pytest.mark.parametrize(
    "name",
    [
        "a\n/srv/forged/flask-1.0.dist-info",
        "a\n#searched\t/home",
        "ends-with-a-line-feed\n",
        r"a\n/srv/forged/flask-1.0.dist-info",
    ],
)
def test_the_name_of_the_folder_cannot_pose_as_other_lines(openssh, tmp_path, name):
    """SEC-06: whoever makes the folder a root leads to also names it."""
    folder = tmp_path / name
    libraries(folder)
    root = tmp_path / "link"
    root.symlink_to(folder)
    for inventory in collect(openssh, [root]):
        assert inventory.packages == ()
        [unknown] = inventory.unknowns
        assert unknown.reason is UnknownReason.INCOMPLETE
        assert "cannot be read safely" in unknown.detail
