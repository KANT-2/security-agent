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


def library(group, artifact, version):
    """A jar as Maven builds it, with a pom.properties of its own."""
    entry = f"META-INF/maven/{group}/{artifact}/pom.properties"
    return archive({entry: pom(group, artifact, version), "a.class": b"\x00" * 2000})


def test_jars_inside_an_archive_tell_their_group(tmp_path):
    """From the names in them, which a zip keeps as they are, also when the jars themselves are
    packed. A jar that names no group stays known by its file name."""
    root = tmp_path / "srv"
    root.mkdir()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as written:
        log4j = library("org.apache.logging.log4j", "log4j-core", "2.14.1")
        written.writestr("BOOT-INF/lib/log4j-core-2.14.1.jar", log4j)
        written.writestr("BOOT-INF/lib/common-0.0.1.jar", library("com.example", "common", "0.0.1"))
        written.writestr("BOOT-INF/lib/groovy-3.0.24.jar", archive({"a.class": b""}))
        written.writestr("notes.txt", "META-INF/maven/not.a.jar/groovy/pom.properties")
    (root / "shop-1.0.jar").write_bytes(data.getvalue())
    printed = search(root)
    shop, lib = f"{root}/shop-1.0.jar", "BOOT-INF/lib"
    own = f"{lib}/log4j-core-2.14.1.jar\torg.apache.logging.log4j\tlog4j-core"
    assert f"{shop}\town\t{own}\n" in printed
    assert "not.a.jar" not in printed
    assert inventory(root, printed).packages == (
        Package("Maven", "com.example:common", "0.0.1", f"{shop}!/{lib}/common-0.0.1.jar"),
        Package("Maven", "groovy", "3.0.24", f"{shop}!/{lib}/groovy-3.0.24.jar"),
        Package(
            "Maven",
            "org.apache.logging.log4j:log4j-core",
            "2.14.1",
            f"{shop}!/{lib}/log4j-core-2.14.1.jar",
        ),
        # The names in its jars are not its own: the archive is still known by its file name.
        Package("Maven", "shop", "1.0", shop),
    )


def test_a_jar_never_takes_the_group_of_another_jar(tmp_path):
    """OkHttp 2 and 4 have one artifactId and different groups, and OkHttp 4, built with Gradle,
    tells none. Named by OkHttp 2's group, it would match no advisory, in silence (CHK-04). So
    with a jar that has OkHttp 2 merged into it. Two jars that each tell a group keep their own."""
    root = tmp_path / "srv"
    root.mkdir()
    okhttp = "META-INF/maven/com.squareup.okhttp/okhttp/pom.properties"
    old = library("com.fasterxml.jackson.core", "jackson-databind", "2.9.8")
    new = library("tools.jackson.core", "jackson-databind", "3.0.0")
    entries = {
        "lib/all-1.0.jar": archive({okhttp: pom("com.squareup.okhttp", "okhttp", "2.7.5")}),
        "lib/okhttp-2.7.5.jar": library("com.squareup.okhttp", "okhttp", "2.7.5"),
        "lib/okhttp-4.9.1.jar": archive({"okhttp3/OkHttp.class": b""}),
        "lib/jackson-databind-2.9.8.jar": old,
        "lib/jackson-databind-3.0.0.jar": new,
    }
    (root / "app.jar").write_bytes(archive(entries))
    found = inventory(root, search(root)).packages
    assert [(package.name, package.version) for package in found] == [
        ("all", "1.0"),
        ("com.fasterxml.jackson.core:jackson-databind", "2.9.8"),
        ("com.squareup.okhttp:okhttp", "2.7.5"),
        ("okhttp", "4.9.1"),
        ("tools.jackson.core:jackson-databind", "3.0.0"),
    ]


def test_archives_without_jars_inside_are_not_read_whole(tmp_path):
    """Only jars inside an archive are read past the list of names (SEC-03). One whose name unzip
    could read as a pattern or an option is found by its file name and not read."""
    root = tmp_path / "srv"
    root.mkdir()
    (root / "a.jar").write_bytes(library("com.example", "a", "1.0"))
    entries = {
        name: library("com.example", "b", "1.0")
        for name in ("lib/b-1.0.jar", "my lib/b-1.0.jar", "li[b]/b-1.0.jar", "*/b-1.0.jar")
    }
    entries["-d/b-1.0.jar"] = library("com.example", "b", "1.0")
    (root / "b.jar").write_bytes(archive(entries))
    calls = tmp_path / "calls"
    tools = stand_in(tmp_path / "bin", 'printf "%s\\n" "$*" >>"$CALLS"\nexec "$REAL" "$@"\n')
    found = inventory(root, search(root, tools, {"CALLS": str(calls)})).packages
    read = {call for call in calls.read_text().splitlines() if call.endswith(".jar")}
    assert read == {"-p /dev/fd/3 lib/b-1.0.jar", "-p /dev/fd/3 my lib/b-1.0.jar"}
    names = {package.location.removeprefix(f"{root}/b.jar!/"): package.name for package in found}
    assert names == {
        f"{root}/a.jar": "com.example:a",
        "lib/b-1.0.jar": "com.example:b",
        "my lib/b-1.0.jar": "com.example:b",
        "li[b]/b-1.0.jar": "b",
        "*/b-1.0.jar": "b",
        "-d/b-1.0.jar": "b",
    }


def test_a_jar_packed_from_one_endless_line_does_not_stop_the_search(tmp_path):
    """grep keeps a line in memory. It may use JAVA_GREP_MEMORY; past it, the group of that jar is
    not known, here though a name follows the line, and the other jars are read all the same
    (SEC-03)."""
    root = tmp_path / "srv"
    root.mkdir()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as written:
        with written.open("lib/x-1.0.jar", "w") as jar:
            for _ in range(2 * commands.JAVA_GREP_MEMORY // 1024):
                jar.write(b"a" * 1_048_576)
            jar.write(b"\nMETA-INF/maven/com.example/x/pom.properties\n")
        written.writestr("lib/late-1.0.jar", library("com.example", "late", "1.0"))
    (root / "a.jar").write_bytes(data.getvalue())
    found = inventory(root, search(root))
    assert [package.name for package in found.packages] == ["com.example:late", "x"]
    assert found.unknowns == ()


def test_a_jar_inside_prints_only_a_few_short_names(tmp_path):
    """grep reads plain bytes, where a name may be of any length and stand any number of times.
    Without limits, a small archive could print more than the agent takes from a server, and
    lose every Java library of it (SEC-03)."""
    root = tmp_path / "srv"
    root.mkdir()
    name = "META-INF/maven/{}/x/pom.properties\n"
    # x-1 to x-1-1-...: artifacts that all start the file name.
    artifacts = ["x", *("x" + "-1" * count for count in range(1, 20))]
    many = "".join(
        f"META-INF/maven/com.example/{artifact}/pom.properties\n" for artifact in artifacts
    )
    entries = {
        "lib/x-1.0.jar": "".join(name.format(f"{index}" + "a" * 70_000) for index in range(50)),
        "lib/x-2.0.jar": name.format("g" * 200) + name.format("g" * 201),
        "lib/y-1.0.jar": name.format("com.example")
        + "META-INF/maven/com.example/y-1/pom.properties",
        f"lib/x{'-1' * 30}.jar": many,
    }
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as written:
        for entry, contents in entries.items():
            written.writestr(entry, contents)
    (root / "a.jar").write_bytes(data.getvalue())
    printed = search(root)
    own = [line.split("\t")[2:] for line in printed.splitlines() if "\town\t" in line]
    assert [line[0] for line in own].count(f"lib/x{'-1' * 30}.jar") == commands.JAVA_JAR_GROUPS
    assert [line for line in own if "-1-1" not in line[0]] == [
        ["lib/x-2.0.jar", "g" * 200, "x"],
    ]
    assert len(printed) < 5_000
