"""The Java library search, run on this computer by sh on a tree of archives (VUL-03).

The OpenSSH tests show the search over SSH; these drive cases that need a stand-in unzip, or
archives too many to build for each SSH test: what an archive may hold, and how unzip may answer.
"""

import io
import os
import shutil
import subprocess
import zipfile

from agent.access import CommandResult, commands
from agent.packages import COLLECTORS, Package
from agent.results import Unknown, UnknownReason

UNZIP = shutil.which("unzip")


def archive(entries):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as written:
        for name, contents in entries.items():
            written.writestr(name, contents)
    return data.getvalue()


def pom(group, artifact, version):
    return f"groupId={group}\nartifactId={artifact}\nversion={version}\n"


def search(root, tools=None, environment=None):
    """What the search prints of `root`, with `tools` first in PATH."""
    path = os.environ["PATH"] if tools is None else f"{tools}:{os.environ['PATH']}"
    return subprocess.run(
        commands.find_java_packages([str(root)]).arguments,
        capture_output=True,
        text=True,
        env={"PATH": path, **(environment or {})},
        timeout=60,
        check=True,
    ).stdout


def inventory(root, printed):
    return COLLECTORS["java"]._inventory((str(root),), CommandResult(0, printed, ""))


def stand_in(folder, script):
    """An unzip in `folder` that runs `script`, which may call the real one as $REAL."""
    folder.mkdir(exist_ok=True)
    (folder / "unzip").write_text(f"#!/bin/sh\nREAL={UNZIP}\n{script}")
    (folder / "unzip").chmod(0o755)
    return folder


def test_an_archive_swapped_for_a_named_pipe_after_listing_is_still_read(tmp_path):
    """Each archive is opened once, and unzip reads that open file: replacing the path after the
    listing, here with a named pipe that would make unzip wait until the time limit, changes
    nothing (SEC-03)."""
    root = tmp_path / "srv"
    root.mkdir()
    app = root / "app.jar"
    app.write_bytes(
        archive({"META-INF/maven/com.example/app/pom.properties": pom("com.example", "app", "1.0")})
    )
    tools = stand_in(
        tmp_path / "bin",
        '"$REAL" "$@"; status=$?\n'
        'if [ "$1" = -l ]; then mv "$SWAP" "$SWAP.orig"; mkfifo "$SWAP"; fi\n'
        "exit $status\n",
    )
    printed = search(root, tools, {"SWAP": str(app)})
    assert f"{app}\tpom\tcom.example\tapp\t1.0\n" in printed
    assert f"{app}\tlisted\n" in printed


def test_an_archive_whose_path_holds_a_wildcard_is_read_as_itself(tmp_path):
    """unzip reads [ ] * ? in an archive's path as a pattern. It is given the open file instead,
    so each archive gives its own libraries, never another's (SEC-06)."""
    root = tmp_path / "srv"
    root.mkdir()
    for name, artifact in (("x*.jar", "star"), ("xyz.jar", "xyz"), ("a[b].jar", "bracket")):
        properties = pom("com.example", artifact, "1.0")
        (root / name).write_bytes(
            archive({f"META-INF/maven/com.example/{artifact}/pom.properties": properties})
        )
    found = inventory(root, search(root))
    assert found.packages == (
        Package("Maven", "com.example:bracket", "1.0", str(root / "a[b].jar")),
        Package("Maven", "com.example:star", "1.0", str(root / "x*.jar")),
        Package("Maven", "com.example:xyz", "1.0", str(root / "xyz.jar")),
    )
    assert found.unknowns == ()


def test_an_archive_of_more_libraries_than_the_limit_is_cut(tmp_path):
    root = tmp_path / "srv"
    root.mkdir()
    entries = {
        f"BOOT-INF/lib/lib{index}-1.0.jar": b""
        for index in range(commands.JAVA_ARCHIVE_ENTRIES + 1)
    }
    (root / "big.jar").write_bytes(archive(entries))
    printed = search(root)
    lines = printed.splitlines()
    assert sum("\tjar\t" in line for line in lines) == commands.JAVA_ARCHIVE_ENTRIES
    assert f"{root}/big.jar\tcut" in lines
    assert inventory(root, printed).unknowns == (
        Unknown(
            "Java libraries",
            UnknownReason.INCOMPLETE,
            f"1 Java archives hold more than {commands.JAVA_ARCHIVE_ENTRIES} libraries,"
            " and the rest are not checked",
        ),
    )


def test_names_that_are_skipped_count_toward_the_limit(tmp_path):
    """An archive of many names that cannot be shown prints no more lines than the limit, and
    is cut."""
    root = tmp_path / "srv"
    root.mkdir()
    entries = {f"\x01{index}.jar": b"" for index in range(commands.JAVA_ARCHIVE_ENTRIES * 3)}
    (root / "flood.jar").write_bytes(archive(entries))
    lines = search(root).splitlines()
    assert lines.count("#skipped") == commands.JAVA_ARCHIVE_ENTRIES
    assert f"{root}/flood.jar\tcut" in lines


def test_pom_properties_values_follow_the_rules(tmp_path):
    """The last value of a key counts, a later value that cannot be used drops an earlier one,
    values are at most 200 characters, and keys past 64 KiB are not read: that archive is
    unreadable, not passed over in silence (CHK-04)."""
    root = tmp_path / "srv"
    root.mkdir()
    files = {
        "last.jar": pom("com.example", "last", "1.0") + "version=2.0\n",
        "dropped.jar": pom("com.example", "dropped", "1.0") + "version=${project.version}\n",
        "long.jar": pom("com.example", "long", "1" * 201),
        "longest.jar": pom("com.example", "longest", "1" * 200),
        "padded.jar": "#"
        + "x" * commands.JAVA_PROPERTIES_BYTES
        + "\n"
        + pom("com.example", "padded", "1.0"),
    }
    for name, properties in files.items():
        artifact = name.removesuffix(".jar")
        (root / name).write_bytes(
            archive({f"META-INF/maven/com.example/{artifact}/pom.properties": properties})
        )
    printed = search(root)
    assert f"{root}/last.jar\tpom\tcom.example\tlast\t2.0\n" in printed
    assert f"{root}/longest.jar\tpom\tcom.example\tlongest\t{'1' * 200}\n" in printed
    for name in ("dropped.jar", "long.jar", "padded.jar"):
        assert f"{root}/{name}\tpom\t" not in printed
    assert f"{root}/padded.jar\tunreadable\n" in printed
    assert f"{root}/dropped.jar\tunreadable\n" not in printed


# What busybox's unzip before 1.25 lists: the line of dashes under the heading starts with a space.
OLD_BUSYBOX = """\
if [ "$1" != -l ]; then exec "$REAL" "$@"; fi
echo 'Archive:  '"$2"
echo '  Length     Date   Time    Name'
echo ' --------    ----   ----    ----'
echo '        0  01-01-20 00:00   BOOT-INF/lib/log4j-core-2.14.1.jar'
echo ' --------                   -------'
echo '        0                   1 files'
"""


def test_an_old_busybox_unzip_listing_is_read(tmp_path):
    root = tmp_path / "srv"
    root.mkdir()
    (root / "app.jar").write_bytes(archive({"BOOT-INF/lib/log4j-core-2.14.1.jar": b""}))
    printed = search(root, stand_in(tmp_path / "bin", OLD_BUSYBOX))
    assert f"{root}/app.jar\tjar\tBOOT-INF/lib/log4j-core-2.14.1.jar\n" in printed
    assert f"{root}/app.jar\tlisted\n" in printed
