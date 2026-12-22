"""SEC-06: directories named to mislead a library search, on the OpenSSH test server.

Anyone with an account on a server can make them. A search must never lose a library to one
without saying so, and never report what is not there.
"""

import asyncio
import io
import json
import os
import subprocess
import time
import zipfile
from unittest.mock import create_autospec

import pytest

from agent.access import OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS

DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
LABELS = {
    "python": "Python packages",
    "npm": "npm packages",
    "ruby": "Ruby gems",
    "php": "PHP packages",
    "dotnet": ".NET packages",
    "programs": "Go and Rust packages",
    "java": "Java libraries",
}
# Names that would pose as the search's own lines, or break a path in two.
NAMES = ["a\n#searched\t", "a\x1eb", "a\n", "a\tb", "a\x7fb", "a\n#network\t", "a\r"]


def install(folder, search):
    """One library in `folder`, as its installer leaves it."""
    if search == "python":
        (folder / "requests-2.30.0.dist-info").mkdir(parents=True)
        return
    if search == "java":
        folder.mkdir(parents=True)
        (folder / "app.jar").write_bytes(java_archive({"META-INF/maven/a/app/pom.properties": POM}))
        return
    path, contents = {
        "npm": ("node_modules/lodash/package.json", {"name": "lodash", "version": "4.17.20"}),
        "ruby": ("specifications/rack-2.2.8.gemspec", {}),
        "php": (
            "vendor/composer/installed.json",
            {"packages": [{"name": "guzzlehttp/guzzle", "version": "7.4.3"}]},
        ),
        "dotnet": ("Api.deps.json", {"libraries": {"Json/12.0.3": {"type": "package"}}}),
        "programs": (
            "cargo/.crates2.json",
            {
                "installs": {
                    "ripgrep 13.0.0 (registry+https://github.com/rust-lang/crates.io-index)": {}
                }
            },
        ),
    }[search]
    (folder / path).parent.mkdir(parents=True)
    (folder / path).write_text(json.dumps(contents))


# A pom.properties as Maven writes it, with a key someone added that must never leave the server.
POM = "groupId=com.example\nartifactId=app\nversion=1.0\ndb.password=hunter2\n"


def java_archive(entries):
    """The bytes of a jar with these names and contents. zipfile writes any name it is given."""
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as written:
        for name, contents in entries.items():
            written.writestr(name, contents)
    return data.getvalue()


def collect(openssh, root, search):
    server = openssh.server(library_roots=(str(root),))

    async def run():
        async with SshSession(server) as session:
            target = Target(server, session, create_autospec(RootReader, instance=True))
            return await COLLECTORS[search].collect(target, DEBIAN)

    return asyncio.run(run())


def skipped(count):
    return (
        f"{count} directories or files have names that cannot be read safely,"
        " so libraries there are not checked"
    )


@pytest.mark.parametrize("search", LABELS)
def test_a_library_behind_a_misleading_name_is_unknown_and_hides_no_other(
    openssh, tmp_path, search
):
    root = tmp_path / "srv"
    install(root / "app", search)
    for name in NAMES:
        install(root / name, search)
    # What sorts after them is still found, whatever order find takes.
    install(root / "zoo", search)

    inventory = collect(openssh, root, search)

    places = {package.location for package in inventory.packages}
    assert len(inventory.packages) == 2
    assert all(place.startswith((f"{root}/app", f"{root}/zoo")) for place in places)
    [unknown] = inventory.unknowns
    assert (unknown.subject, unknown.detail) == (LABELS[search], skipped(len(NAMES)))


@pytest.mark.parametrize("search", LABELS)
def test_a_name_that_poses_as_a_library_adds_none(openssh, tmp_path, search):
    """A line break in a name could start a line that names a library, or end a file early."""
    root = tmp_path / "srv"
    install(root / "x\n" / "fake", search)
    install(root / "x\x1e" / "fake", search)
    inventory = collect(openssh, root, search)
    assert inventory.packages == ()
    assert [unknown.detail for unknown in inventory.unknowns] == [skipped(2)]


@pytest.mark.parametrize("search", LABELS)
def test_other_files_with_such_names_hide_nothing(openssh, tmp_path, search):
    """A Mac leaves files named Icon and a carriage return: they do not make a server unknown."""
    root = tmp_path / "srv"
    install(root, search)
    (root / "Icon\r").write_text("")
    inventory = collect(openssh, root, search)
    assert len(inventory.packages) == 1
    assert inventory.unknowns == ()


@pytest.mark.parametrize("search", ["npm", "php", "dotnet", "programs"])
def test_a_named_pipe_is_not_waited_for(openssh, tmp_path, search):
    """Reading one waits for a writer, for as long as the whole search may take."""
    root = tmp_path / "srv"
    install(root / "app", search)
    install(root / "pipe", search)
    [file] = [path for path in (root / "pipe").rglob("*.json")]
    file.unlink()
    os.mkfifo(file)
    started = time.monotonic()
    inventory = collect(openssh, root, search)
    assert time.monotonic() - started < 10
    assert len(inventory.packages) == 1
    [unknown] = inventory.unknowns
    assert unknown.detail.startswith("1 ") and "could not be read" in unknown.detail


def test_a_link_to_a_file_is_read(openssh, tmp_path):
    root = tmp_path / "srv"
    install(tmp_path / "store", "npm")
    (root / "node_modules/lodash").mkdir(parents=True)
    (root / "node_modules/lodash/package.json").symlink_to(
        tmp_path / "store/node_modules/lodash/package.json"
    )
    assert [p.name for p in collect(openssh, root, "npm").packages] == ["lodash"]


def test_one_deeply_nested_file_does_not_end_the_search(openssh, tmp_path):
    root = tmp_path / "srv"
    install(root / "app", "npm")
    deep = root / "node_modules/deep"
    deep.mkdir(parents=True)
    (deep / "package.json").write_text("[" * 200_000)
    inventory = collect(openssh, root, "npm")
    assert [p.name for p in inventory.packages] == ["lodash"]
    assert [u.detail for u in inventory.unknowns] == ["1 package.json files could not be read"]


def test_unmanaged_software_is_one_line_each(tmp_path):
    """The script's own places are the computer's, so it runs here on a folder of the test's."""
    for name in ("tool", "a\nsnap\tb"):
        (tmp_path / name).mkdir()
    script = commands.list_unmanaged_software().arguments[2].replace("/opt/", f"{tmp_path}/")
    script = script.replace("/usr/local/", f"{tmp_path}/none/").replace(
        "/var/", f"{tmp_path}/none/"
    )
    printed = subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, check=True
    ).stdout
    assert f"unmanaged\t{tmp_path}/tool\n" in printed
    assert f"unmanaged\t{tmp_path}/asnapb\n" in printed
    assert not [line for line in printed.splitlines() if line.startswith("snap\t")]


# Names inside an archive that would pose as lines of the Java search, break one, read as an
# option or as unzip's wildcards, or are longer than any jar's name. Each is skipped and counted.
HOSTILE_ENTRIES = [
    "BOOT-INF/lib/a\n/srv/x.jar\tpom\tcom.evil\tevil\t1.0-1.0.jar",
    "BOOT-INF/lib/a\tb-1.0.jar",
    "BOOT-INF/lib/a\x1b[2Jb-1.0.jar",
    "BOOT-INF/lib/a\x7fb-1.0.jar",
    "BOOT-INF/lib/caf\u00e9-1.0.jar",
    "BOOT-INF/lib/a?b-1.0.jar",
    "BOOT-INF/lib/" + "x" * 2000 + "-1.0.jar",
    "META-INF/maven/*/*/pom.properties",
    "META-INF/maven/a?/b/pom.properties",
    "META-INF/maven/[a]/b/pom.properties",
    "META-INF/maven/a b/c/pom.properties",
    "META-INF/maven/a\nb/c/pom.properties",
]
# Names that are printed, as data that can neither run nor be taken for a library.
HARMLESS_ENTRIES = ["BOOT-INF/lib/-rf.jar", "BOOT-INF/lib/--help-1.0.jar", "BOOT-INF/lib/*.jar"]


def test_names_inside_a_java_archive_never_pose_as_lines(openssh, tmp_path):
    """SEC-06: whoever built an archive chose its names. They stay one line each or are counted,
    never reach unzip as an option or a wildcard, and nothing but three keys of a pom.properties
    leaves the server (CHK-06)."""
    root = tmp_path / "srv"
    root.mkdir()
    entries = {name: POM for name in HOSTILE_ENTRIES + HARMLESS_ENTRIES}
    entries["META-INF/maven/a/app/pom.properties"] = POM
    entries["BOOT-INF/lib/snakeyaml-1.33.jar"] = b""
    (root / "app.jar").write_bytes(java_archive(entries))

    inventory = collect(openssh, root, "java")
    printed = asyncio.run(openssh.run(str(commands.find_java_packages([str(root)]))))

    assert [(p.name, p.version) for p in inventory.packages] == [
        ("com.example:app", "1.0"),
        ("snakeyaml", "1.33"),
    ]
    [unknown] = inventory.unknowns
    assert (unknown.subject, unknown.detail) == ("Java libraries", skipped(len(HOSTILE_ENTRIES)))
    assert "hunter2" not in printed and "evil" not in printed
    for line in printed.splitlines():
        assert all(character.isprintable() or character == "\t" for character in line), line
        assert line.startswith((f"{root}/app.jar\t", "#skipped", "#searched\t")), line


def test_a_java_archive_that_is_a_named_pipe_is_not_waited_for(openssh, tmp_path):
    """Only regular files, and links to them, are read."""
    root = tmp_path / "srv"
    install(root / "app", "java")
    os.mkfifo(root / "pipe.jar")
    started = time.monotonic()
    inventory = collect(openssh, root, "java")
    assert time.monotonic() - started < 10
    assert len(inventory.packages) == 1
    assert inventory.unknowns == ()
