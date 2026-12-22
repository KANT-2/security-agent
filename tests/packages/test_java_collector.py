import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, Package
from agent.packages.java_collector import artifact_and_version
from agent.results import Unknown, UnknownError, UnknownReason
from agent.servers import Server

ROOTS = ("/srv", "/opt", "/usr/lib")
SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA", 22, ROOTS)
DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")
SHOP = "/srv/shop/shop.jar"
WAR = "/opt/tomcat/webapps/api.war"
EXPLODED = "/opt/tomcat/webapps/admin/WEB-INF/lib"

# What find_java_packages prints: a Spring Boot application with its own pom.properties and
# jars inside, a war, an exploded war's jars, a shaded jar, and the distribution's JDK.
SEARCH = (
    f"{SHOP}\tpom\tcom.example\tshop\t1.4.0\n"
    f"{SHOP}\tjar\tBOOT-INF/lib/log4j-core-2.14.1.jar\n"
    f"{SHOP}\tjar\tBOOT-INF/lib/log4j-1.2-api-2.17.1.jar\n"
    f"{SHOP}\tjar\tBOOT-INF/lib/spring-boot-loader.jar\n"
    f"{SHOP}\tlisted\n"
    f"{WAR}\tjar\tWEB-INF/lib/jackson-databind-2.13.4.2.jar\n"
    f"{WAR}\tlisted\n"
    f"{EXPLODED}/commons-text-1.9.jar\tpom\torg.apache.commons\tcommons-text\t1.9\n"
    f"{EXPLODED}/commons-text-1.9.jar\tlisted\n"
    # Gradle builds jars without pom.properties: known by the file name.
    f"{EXPLODED}/spring-beans-5.3.17.jar\tlisted\n"
    f"{EXPLODED}/app.jar\tlisted\n"
    "/srv/tools/all.jar\tpom\tcom.google.guava\tguava\t32.1.2-jre\n"
    "/srv/tools/all.jar\tpom\torg.yaml\tsnakeyaml\t1.33\n"
    "/srv/tools/all.jar\tlisted\n"
    "#searched\t/srv\n"
    "#searched\t/opt\n"
    "/usr/lib/jvm/java-17-openjdk-amd64/lib/jrt-fs.jar\tlisted\n"
    "/usr/lib/jvm/java-17-openjdk-amd64/lib/x.jar\tpom\tcom.example\tjdk\t1.0\n"
    "#searched\t/usr/lib\n"
)


def collect(stdout, exit_code=0):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(exit_code, stdout, "")
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    inventory = asyncio.run(COLLECTORS["java"].collect(target, DEBIAN))
    return inventory, [call.args[0] for call in session.run.call_args_list]


def test_libraries_of_every_archive_are_found():
    """With pom.properties as groupId:artifactId; jars inside, which tell no group here, by their
    artifactId alone, at the archive's path and their own in it."""
    inventory, sent = collect(SEARCH)
    assert sent == [commands.find_java_packages(ROOTS)]
    assert inventory.packages == (
        Package("Maven", "com.example:shop", "1.4.0", SHOP),
        Package("Maven", "com.google.guava:guava", "32.1.2-jre", "/srv/tools/all.jar"),
        Package(
            "Maven",
            "jackson-databind",
            "2.13.4.2",
            f"{WAR}!/WEB-INF/lib/jackson-databind-2.13.4.2.jar",
        ),
        Package(
            "Maven", "log4j-1.2-api", "2.17.1", f"{SHOP}!/BOOT-INF/lib/log4j-1.2-api-2.17.1.jar"
        ),
        Package("Maven", "log4j-core", "2.14.1", f"{SHOP}!/BOOT-INF/lib/log4j-core-2.14.1.jar"),
        Package(
            "Maven", "org.apache.commons:commons-text", "1.9", f"{EXPLODED}/commons-text-1.9.jar"
        ),
        Package("Maven", "org.yaml:snakeyaml", "1.33", "/srv/tools/all.jar"),
        Package("Maven", "spring-beans", "5.3.17", f"{EXPLODED}/spring-beans-5.3.17.jar"),
    )
    assert inventory.unknowns == ()


INNER = "lib/log4j-core-2.14.1.jar"


def inner_names(*lines):
    """What the inner jar log4j-core-2.14.1.jar of /srv/shop-1.0.jar is named, given the lines the
    search prints of it, and that the archive keeps its own name."""
    shop = "/srv/shop-1.0.jar"
    lines = (f"jar\t{INNER}", *lines, "listed")
    printed = "".join(f"{shop}\t{line}\n" for line in lines)
    inventory, _ = collect(printed + "#searched\t/srv\n#searched\t/opt\n#searched\t/usr/lib\n")
    assert inventory.unknowns == ()
    names = {package.location: package.name for package in inventory.packages}
    assert names.pop(shop) == "shop"
    assert list(names) == [f"{shop}!/{INNER}"]
    return names.popitem()[1]


def test_a_jar_inside_takes_the_group_told_in_it():
    group = "org.apache.logging.log4j"
    assert inner_names(f"own\t{INNER}\t{group}\tlog4j-core") == f"{group}:log4j-core"
    # Another library merged into it changes nothing.
    merged = f"own\t{INNER}\tcom.example\tlog4j"
    assert inner_names(merged, f"own\t{INNER}\t{group}\tlog4j-core") == f"{group}:log4j-core"


@pytest.mark.parametrize(
    "lines",
    [
        (),
        # Told in another jar of the same archive, or for another artifact.
        ("own\tlib/all-1.0.jar\tcom.example\tlog4j-core",),
        (f"own\t{INNER}\tcom.example\tlog4j",),
        # Two groups: which one is the jar's is not known.
        (f"own\t{INNER}\tcom.example\tlog4j-core", f"own\t{INNER}\torg.example\tlog4j-core"),
        # Lines of another shape: a server may print anything.
        (f"own\t{INNER}\ta:b\tlog4j-core",),
        (f"own\t{INNER}\t-x\tlog4j-core",),
        (f"own\t{INNER}\tcom.example\tlog4j-core\textra",),
        (f"own\t{INNER}\tlog4j-core",),
        ("own\tcom.example\tlog4j-core",),
        (f"own\t{INNER}",),
        ("own",),
    ],
)
def test_a_jar_inside_without_one_group_is_named_by_its_file(lines):
    assert inner_names(*lines) == "log4j-core"


def test_java_of_the_distribution_is_left_out():
    """/usr/lib/jvm, /usr/share/java and /usr/share/maven-repo (decided 2026-12-22)."""
    inventory, _ = collect(SEARCH)
    assert not [p for p in inventory.packages if p.location.startswith("/usr/")]
    lines = "".join(
        f"{place}x/log4j-core-2.14.1.jar\tlisted\n" for place in commands.JAVA_DISTRIBUTION_PLACES
    )
    assert collect(lines + "#searched\t/srv\n")[0].packages == ()


@pytest.mark.parametrize(
    "file, found",
    [
        ("log4j-core-2.14.1.jar", ("log4j-core", "2.14.1")),
        ("log4j-1.2-api-2.17.1.jar", ("log4j-1.2-api", "2.17.1")),
        ("log4j-1.2.17.jar", ("log4j", "1.2.17")),
        ("guava-32.1.2-jre.jar", ("guava", "32.1.2-jre")),
        ("guava-31.1-android.jar", ("guava", "31.1-android")),
        (
            "netty-transport-native-epoll-4.1.94.Final-linux-x86_64.jar",
            ("netty-transport-native-epoll", "4.1.94.Final"),
        ),
        (
            "netty-tcnative-boringssl-static-2.0.61.Final-osx-aarch_64.jar",
            ("netty-tcnative-boringssl-static", "2.0.61.Final"),
        ),
        ("jackson-databind-2.13.4.2.jar", ("jackson-databind", "2.13.4.2")),
        ("bcprov-jdk18on-1.76.jar", ("bcprov-jdk18on", "1.76")),
        ("commons-lang3-3.12.0.jar", ("commons-lang3", "3.12.0")),
        ("h2-2.1.214.jar", ("h2", "2.1.214")),
        ("javax.inject-1.jar", ("javax.inject", "1")),
        ("spring-boot-3.0.0-M1.jar", ("spring-boot", "3.0.0-M1")),
        ("struts2-core-2.5.30.jar", ("struts2-core", "2.5.30")),
        ("groovy-all-2.0.0-beta-3.jar", ("groovy-all", "2.0.0-beta-3")),
        ("app-2.0.0-20230101.123456-1.jar", ("app", "2.0.0-20230101.123456-1")),
        ("jetty-util-9.4.50.v20221201.jar", ("jetty-util", "9.4.50.v20221201")),
        # A classifier for the JDK a jar was built for is not part of the version: Maven Central
        # has json-lib 2.4 only as json-lib-2.4-jdk15.jar.
        ("json-lib-2.4-jdk15.jar", ("json-lib", "2.4")),
        ("hsqldb-2.7.2-jdk8.jar", ("hsqldb", "2.7.2")),
        ("bcprov-jdk15on-1.70.jar", ("bcprov-jdk15on", "1.70")),
        # Guava's first releases were r03 to r09.
        ("guava-r09.jar", ("guava", "r09")),
        ("foo-1-r2.jar", ("foo", "1-r2")),
        ("app.jar", None),
        ("myapp-SNAPSHOT.jar", None),
        ("spring-boot-loader.jar", None),
        ("1.0.jar", None),
        ("-rf.jar", None),
        ("--version-1.0.jar", None),
        ("*-1.0.jar", None),
        ("a b-1.0.jar", None),
        ("a^Jb-1.0.jar", None),
        ("log4j-core-2.14.1.war", None),
    ],
)
def test_file_names_tell_artifact_and_version(file, found):
    assert artifact_and_version(file) == found


def test_archives_that_were_not_read_are_counted():
    """Cut at the most entries, or not a zip at all (CHK-04)."""
    lines = (
        "/srv/a.jar\tunreadable\n"
        "/srv/b.jar\tpom\tcom.example\tb\t1.0\n"
        "/srv/b.jar\tunreadable\n"
        "/srv/b.jar\tlisted\n"
        "/srv/c.war\tcut\n"
        "/srv/c.war\tjar\tWEB-INF/lib/snakeyaml-1.33.jar\n"
        "#searched\t/srv\n#searched\t/opt\n#searched\t/usr/lib\n"
    )
    inventory, _ = collect(lines)
    assert [p.name for p in inventory.packages] == ["com.example:b", "snakeyaml"]
    assert inventory.unknowns == (
        Unknown("Java libraries", UnknownReason.INCOMPLETE, "2 Java archives could not be read"),
        Unknown(
            "Java libraries",
            UnknownReason.INCOMPLETE,
            f"1 Java archives hold more than {commands.JAVA_ARCHIVE_ENTRIES} libraries,"
            " and the rest are not checked",
        ),
    )


def test_a_server_without_unzip_is_unknown_not_unchecked():
    """Its archives are counted; it is not software nothing here can check (decided 2026-12-22).
    Their names alone are not reported."""
    lines = (
        "/srv/a.jar\tnounzip\n/srv/b.war\tnounzip\n/srv/log4j-core-2.14.1.jar\tnounzip\n"
        "#searched\t/srv\n#searched\t/opt\n#searched\t/usr/lib\n"
    )
    inventory, _ = collect(lines)
    assert inventory.packages == ()
    assert inventory.unknowns == (
        Unknown(
            "Java libraries",
            UnknownReason.INCOMPLETE,
            "unzip is not installed, so 3 Java archives were not read,"
            " and libraries in them are not checked",
        ),
    )


def test_a_server_without_archives_has_no_unknown():
    searched = "".join(f"#searched\t{root}\n" for root in ROOTS)
    assert collect(searched)[0].unknowns == ()


@pytest.mark.parametrize(
    "line",
    [
        "/srv/a.jar\tpom\tcom.example\tb\t1.0\tpassword=hunter2",
        "/srv/a.jar\tpom\tcom.example\tb",
        "/srv/a.jar\tpom\t-g\tb\t1.0",
        "/srv/a.jar\tpom\tcom.example\tb\t1.0 2.0",
        "/srv/a.jar\tpom\tcom:example\tb\t1.0",
        "/srv/a.jar\tjar\tlib/a-1.0.jar\textra",
        # A status with more fields: the archive's own name would otherwise name a library.
        "/srv/log4j-core-2.14.1.jar\tlisted\textra",
        "/srv/a.jar\tsomething",
        "/srv/a.jar",
    ],
)
def test_lines_of_another_shape_add_nothing(line):
    """A server may print anything: only lines of the documented shape are read."""
    inventory, _ = collect(f"{line}\n#searched\t/srv\n#searched\t/opt\n#searched\t/usr/lib\n")
    assert inventory.packages == ()
    assert "hunter2" not in repr(inventory)


def test_places_not_searched_in_time_are_reported():
    cut = SEARCH[: SEARCH.index("#searched\t/opt")]
    inventory, _ = collect(cut, exit_code=124)
    assert (
        Unknown(
            "Java libraries in /usr/lib", UnknownReason.INCOMPLETE, "not searched within 5 minutes"
        )
        in inventory.unknowns
    )


def test_a_search_that_failed_at_once_is_unknown():
    with pytest.raises(UnknownError) as error:
        collect("", exit_code=2)
    assert error.value.unknown.reason is UnknownReason.COLLECTION_FAILED


def test_an_archive_whose_path_cannot_be_shown_is_counted_once():
    """The search prints several lines of each archive. A path that cannot be kept is one
    skipped archive, not one for each of its lines (SEC-06)."""
    archive = "/srv/a\u00a0b/app.jar"
    lines = (
        f"{archive}\tjar\tBOOT-INF/lib/a-1.0.jar\n{archive}\tjar\tBOOT-INF/lib/b-1.0.jar\n"
        f"{archive}\tjar\tBOOT-INF/lib/c-1.0.jar\n{archive}\tlisted\n"
        "#searched\t/srv\n#searched\t/opt\n#searched\t/usr/lib\n"
    )
    inventory, _ = collect(lines)
    assert inventory.packages == ()
    [unknown] = inventory.unknowns
    assert unknown.detail.startswith("1 directories or files have names")
