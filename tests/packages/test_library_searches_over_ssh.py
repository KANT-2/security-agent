"""The Ruby, PHP, .NET and Java library searches, run by the OpenSSH test server on a tree of files.

The collectors' own tests give them what a search prints; these show that the searches print it.
"""

import asyncio
import io
import json
import shutil
import subprocess
import zipfile
from unittest.mock import create_autospec

from agent.access import OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, Package
from agent.results import Unknown, UnknownError, UnknownReason

DEBIAN = OperatingSystem("debian", "12", "Debian 12", "6.1.0-21-amd64")


def tree(root):
    """Libraries as RubyGems, Bundler, Composer and the .NET SDK leave them, with decoys, and a
    directory the scan account may not read."""
    bundle = root / "app/vendor/bundle/ruby/3.2.0"
    for name in ("rack-2.2.8", "nokogiri-1.15.5-x86_64-linux"):
        (bundle / "specifications").mkdir(parents=True, exist_ok=True)
        (bundle / f"specifications/{name}.gemspec").write_text("# stub\n")
        (bundle / f"gems/{name}/lib").mkdir(parents=True)
    # A gem from git has no specification of its own, and no release.
    (bundle / "bundler/gems/internal-abc123").mkdir(parents=True)
    (bundle / "bundler/gems/internal-abc123/internal.gemspec").write_text("# stub\n")
    rbenv = root / "deploy/.rbenv/versions/3.2.2/lib/ruby/gems/3.2.0/specifications/default"
    rbenv.mkdir(parents=True)
    (rbenv / "uri-0.12.1.gemspec").write_text("# stub\n")

    shop = root / "shop/vendor/composer"
    shop.mkdir(parents=True)
    packages = [{"name": "guzzlehttp/guzzle", "version": "7.4.3", "description": "secret"}]
    (shop / "installed.json").write_text(json.dumps({"packages": packages}, indent=4))
    # Composer's other files, and an installed.json that is not Composer's.
    (shop / "installed.php").write_text("<?php return array();\n")
    (shop / "../../installed.json").write_text('[{"name": "not/composer", "version": "1.0"}]')
    blog = root / "blog/vendor/composer"
    blog.mkdir(parents=True)
    (blog / "installed.json").write_text('[{"name": "monolog/monolog", "version": "1.25.1"}]')
    # Larger than the 1 MiB that is read: cut, so it cannot be read.
    large = root / "large/vendor/composer"
    large.mkdir(parents=True)
    many = [
        {"name": f"acme/p{n}", "version": "1.0.0", "description": "x" * 100} for n in range(9000)
    ]
    (large / "installed.json").write_text(json.dumps({"packages": many}))

    api = root / "api"
    api.mkdir()
    libraries = {
        "Api/1.0.0": {"type": "project"},
        "Newtonsoft.Json/12.0.3": {"type": "package", "sha512": "sha512-secret"},
        "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.0": {"type": "runtimepack"},
    }
    (api / "Api.deps.json").write_text(json.dumps({"libraries": libraries}))
    (api / "Api.runtimeconfig.json").write_text("{}")

    locked = root / "locked"
    (locked / "vendor/composer").mkdir(parents=True)
    locked.chmod(0o000)


def collect(openssh, root, name):
    server = openssh.server(library_roots=(str(root),))

    async def run():
        async with SshSession(server) as session:
            # A server without the sudo rule for looking into folders the scan account cannot read.
            reader = create_autospec(RootReader, instance=True)
            reader.run.side_effect = UnknownError(
                "library names", UnknownReason.ROOT_REQUIRED, "no sudo rule"
            )
            target = Target(server, session, reader)
            return await COLLECTORS[name].collect(target, DEBIAN)

    return asyncio.run(run())


def denied(root, label):
    return Unknown(
        label,
        UnknownReason.PERMISSION_DENIED,
        f"the scan account may not read {root / 'locked'}, so libraries there are not checked",
    )


def test_gems_are_found_by_the_names_of_their_specifications(openssh, tmp_path):
    root = tmp_path / "srv"
    tree(root)
    try:
        inventory = collect(openssh, root, "ruby")
    finally:
        (root / "locked").chmod(0o700)
    bundle = str(root / "app/vendor/bundle/ruby/3.2.0")
    rbenv = str(root / "deploy/.rbenv/versions/3.2.2/lib/ruby/gems/3.2.0")
    assert inventory.packages == (
        Package("RubyGems", "nokogiri", "1.15.5", bundle),
        Package("RubyGems", "rack", "2.2.8", bundle),
        Package("RubyGems", "uri", "0.12.1", rbenv),
    )
    assert inventory.unknowns == (denied(root, "Ruby gems"),)


def test_composer_projects_are_read_and_large_files_are_counted(openssh, tmp_path):
    root = tmp_path / "srv"
    tree(root)
    try:
        inventory = collect(openssh, root, "php")
    finally:
        (root / "locked").chmod(0o700)
    assert inventory.packages == (
        Package("Packagist", "guzzlehttp/guzzle", "7.4.3", str(root / "shop/vendor")),
        Package("Packagist", "monolog/monolog", "1.25.1", str(root / "blog/vendor")),
    )
    cut = Unknown(
        "PHP packages", UnknownReason.INCOMPLETE, "1 installed.json files could not be read"
    )
    assert cut in inventory.unknowns
    assert denied(root, "PHP packages") in inventory.unknowns
    assert "secret" not in repr(inventory)


def test_dotnet_packages_are_read_from_deps_json(openssh, tmp_path):
    root = tmp_path / "srv"
    tree(root)
    try:
        inventory = collect(openssh, root, "dotnet")
    finally:
        (root / "locked").chmod(0o700)
    api = str(root / "api")
    assert inventory.packages == (
        Package("NuGet", "Microsoft.NETCore.App.Runtime.linux-x64", "8.0.0", api),
        Package("NuGet", "Newtonsoft.Json", "12.0.3", api),
    )
    assert inventory.unknowns == (denied(root, ".NET packages"),)
    assert "secret" not in repr(inventory)


def archive(entries, compression=zipfile.ZIP_DEFLATED):
    """The bytes of a zip, as jar, war and ear files are, with the given names and contents."""
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression) as written:
        for name, contents in entries.items():
            written.writestr(name, contents)
    return data.getvalue()


def pom(group, artifact, version, *more):
    """A pom.properties as Maven writes it into each jar it builds."""
    lines = [
        "#Generated by Maven",
        f"groupId={group}",
        f"artifactId={artifact}",
        f"version={version}",
    ]
    return "\n".join([*lines, *more]) + "\n"


def jar(path, entries, prefix=b""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(prefix + archive(entries))


# A jar of a library as Maven Central has it, which applications carry inside them.
LOG4J = archive(
    {
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
        "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": pom(
            "org.apache.logging.log4j", "log4j-core", "2.14.1"
        ),
        "org/apache/logging/log4j/core/Logger.class": b"\xca\xfe\xba\xbe",
    }
)


def java_tree(root):
    """Java applications as Spring Boot, Tomcat, an application server and the Maven Shade plugin
    leave them, with a file that is not a zip and a directory the scan account may not read."""
    shop = {
        "META-INF/MANIFEST.MF": "Main-Class: org.springframework.boot.loader.JarLauncher\n",
        "META-INF/maven/com.example/shop/pom.properties": pom(
            "com.example", "shop", "1.4.0", "spring.datasource.password=hunter2"
        ),
        "BOOT-INF/classes/application.properties": "password=hunter2\n",
        # Spring Boot stores the jars inside uncompressed.
        "BOOT-INF/lib/log4j-core-2.14.1.jar": LOG4J,
        "BOOT-INF/lib/log4j-1.2-api-2.17.1.jar": archive({"META-INF/MANIFEST.MF": ""}),
        "org/springframework/boot/loader/JarLauncher.class": b"\xca\xfe\xba\xbe",
    }
    jar(root / "shop/shop.jar", shop)
    # A fully executable Spring Boot jar starts with a shell script.
    launcher = {
        "META-INF/maven/com.example/launcher/pom.properties": pom("com.example", "launcher", "2.0")
    }
    jar(root / "shop/launcher.jar", launcher, prefix=b'#!/bin/bash\nexec java -jar "$0"\n')

    api = {
        "META-INF/maven/com.example/api/pom.properties": pom("com.example", "api", "1.0.0"),
        "WEB-INF/web.xml": "<web-app/>",
        "WEB-INF/lib/jackson-databind-2.13.4.2.jar": archive({"META-INF/MANIFEST.MF": ""}),
    }
    jar(root / "tomcat/webapps/api.war", api)
    # A war Tomcat unpacked: its jars are found as jars. Gradle writes no pom.properties.
    lib = root / "tomcat/webapps/admin/WEB-INF/lib"
    text = {
        "META-INF/maven/org.apache.commons/commons-text/pom.properties": pom(
            "org.apache.commons", "commons-text", "1.9"
        )
    }
    jar(lib / "commons-text-1.9.jar", text)
    jar(lib / "spring-beans-5.3.17.jar", {"org/springframework/beans/BeanUtils.class": b""})
    jar(lib / "admin.jar", {"META-INF/MANIFEST.MF": ""})

    ear = {
        "META-INF/application.xml": "<application/>",
        "lib/commons-io-2.11.0.jar": archive({"META-INF/MANIFEST.MF": ""}),
        "orders-ejb.jar": archive({"META-INF/ejb-jar.xml": ""}),
        "orders-web.war": archive({"WEB-INF/lib/snakeyaml-1.33.jar": b""}),
    }
    jar(root / "jboss/orders.ear", ear)

    # A shaded jar: the libraries merged into it keep their pom.properties.
    shaded = {
        "META-INF/maven/com.google.guava/guava/pom.properties": pom(
            "com.google.guava", "guava", "32.1.2-jre"
        ),
        "META-INF/maven/org.yaml/snakeyaml/pom.properties": (
            "groupId = org.yaml\r\nartifactId: snakeyaml\r\nversion=1.33\r\n"
        ),
        "META-INF/maven/com.example/unfiltered/pom.properties": pom(
            "com.example", "unfiltered", "${project.version}"
        ),
    }
    jar(root / "tools/all.jar", shaded)

    (root / "tools/broken.jar").write_text("not a zip\n")
    (root / "tools/current.jar").symlink_to(root / "tools/all.jar")

    locked = root / "locked"
    locked.mkdir()
    jar(locked / "hidden-1.0.jar", {"META-INF/MANIFEST.MF": ""})
    locked.chmod(0o000)


def collect_java(openssh, root):
    try:
        return collect(openssh, root, "java")
    finally:
        (root / "locked").chmod(0o700)


def test_java_libraries_are_read_from_the_archives(openssh, tmp_path):
    root = tmp_path / "srv"
    java_tree(root)
    inventory = collect_java(openssh, root)
    shop, war = root / "shop/shop.jar", root / "tomcat/webapps/api.war"
    lib, tools = root / "tomcat/webapps/admin/WEB-INF/lib", root / "tools"
    assert inventory.packages == (
        Package("Maven", "com.example:api", "1.0.0", str(war)),
        Package("Maven", "com.example:launcher", "2.0", str(root / "shop/launcher.jar")),
        Package("Maven", "com.example:shop", "1.4.0", str(shop)),
        Package("Maven", "com.google.guava:guava", "32.1.2-jre", str(tools / "all.jar")),
        Package("Maven", "com.google.guava:guava", "32.1.2-jre", str(tools / "current.jar")),
        Package(
            "Maven", "commons-io", "2.11.0", f"{root}/jboss/orders.ear!/lib/commons-io-2.11.0.jar"
        ),
        Package(
            "Maven",
            "jackson-databind",
            "2.13.4.2",
            f"{war}!/WEB-INF/lib/jackson-databind-2.13.4.2.jar",
        ),
        Package(
            "Maven", "log4j-1.2-api", "2.17.1", f"{shop}!/BOOT-INF/lib/log4j-1.2-api-2.17.1.jar"
        ),
        Package(
            "Maven", "org.apache.commons:commons-text", "1.9", str(lib / "commons-text-1.9.jar")
        ),
        Package(
            "Maven",
            "org.apache.logging.log4j:log4j-core",
            "2.14.1",
            f"{shop}!/BOOT-INF/lib/log4j-core-2.14.1.jar",
        ),
        Package("Maven", "org.yaml:snakeyaml", "1.33", str(tools / "all.jar")),
        Package("Maven", "org.yaml:snakeyaml", "1.33", str(tools / "current.jar")),
        Package("Maven", "spring-beans", "5.3.17", str(lib / "spring-beans-5.3.17.jar")),
    )
    assert inventory.unknowns == (
        denied(root, "Java libraries"),
        Unknown("Java libraries", UnknownReason.INCOMPLETE, "1 Java archives could not be read"),
    )


def test_only_three_keys_of_pom_properties_leave_the_server(openssh, tmp_path):
    """The rest of each pom.properties, and every other file in the archives, stay (CHK-06)."""
    root = tmp_path / "srv"
    java_tree(root)
    try:
        printed = asyncio.run(openssh.run(str(commands.find_java_packages([str(root)]))))
    finally:
        (root / "locked").chmod(0o700)
    assert "hunter2" not in printed
    assert "Generated by Maven" not in printed and "Main-Class" not in printed
    assert f"{root}/shop/shop.jar\tpom\tcom.example\tshop\t1.4.0\n" in printed


def test_archives_are_not_unpacked(openssh, tmp_path):
    """Nothing is written: below the roots, every file stays as it was, and none is added."""
    root = tmp_path / "srv"
    java_tree(root)
    (root / "locked").chmod(0o700)

    def files():
        return {path: path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}

    before = files()
    inventory = collect(openssh, root, "java")
    assert inventory.packages
    assert files() == before


def test_a_server_whose_unzip_does_not_run_is_unknown(openssh, tmp_path):
    """As on a server where unzip is not installed: the archives are counted, and none is read.
    The shell answers 127 for a program it cannot find."""
    root = tmp_path / "srv"
    java_tree(root)
    (openssh.bin / "unzip").write_text("#!/bin/sh\necho 'sh: unzip: not found' >&2\nexit 127\n")
    (openssh.bin / "unzip").chmod(0o755)
    inventory = collect_java(openssh, root)
    assert inventory.packages == ()
    assert inventory.unknowns == (
        denied(root, "Java libraries"),
        Unknown(
            "Java libraries",
            UnknownReason.INCOMPLETE,
            "unzip is not installed, so 10 Java archives were not read,"
            " and libraries in them are not checked",
        ),
    )


def test_a_server_without_unzip_lists_its_archives(tmp_path):
    """The search on this computer with a PATH that has no unzip at all, as a minimal Debian has
    none: each archive is printed as not read. Without archives nothing is printed of them."""
    root = tmp_path / "srv"
    java_tree(root)
    (root / "locked").chmod(0o700)
    tools = tmp_path / "bin"
    tools.mkdir()
    for program in ("sh", "nice", "timeout", "find", "awk", "head", "readlink", "ionice"):
        if found := shutil.which(program):
            (tools / program).symlink_to(found)
    command = commands.find_java_packages([str(root), str(tmp_path / "empty")])
    (tmp_path / "empty").mkdir()
    printed = subprocess.run(
        command.arguments, capture_output=True, text=True, env={"PATH": str(tools)}, check=True
    ).stdout
    lines = sorted(line for line in printed.splitlines() if not line.startswith("#"))
    assert len(lines) == 11
    assert all(line.endswith("\tnounzip") for line in lines)
    assert f"#searched\t{tmp_path / 'empty'}" in printed


def encrypted(entries):
    """A zip whose entries are marked as encrypted, as `zip -e` makes them. unzip asks for a
    password on the terminal, and an SSH session without one has none."""
    data = bytearray(archive(entries, zipfile.ZIP_STORED))
    for header, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = 0
        while (start := data.find(header, start)) >= 0:
            data[start + flags] |= 1
            start += 4
    return bytes(data)


def test_an_encrypted_pom_properties_is_unreadable_and_waits_for_nothing(openssh, tmp_path):
    """An encrypted entry is counted as unreadable. unzip would ask for its password on the
    terminal, and the search's SSH session has none, so nothing waits. The search must never ask
    for a terminal; the </dev/null given to unzip is checked in test_commands."""
    root = tmp_path / "srv"
    root.mkdir()
    entries = {
        "META-INF/maven/com.example/app/pom.properties": pom("com.example", "app", "1.0"),
        "BOOT-INF/lib/snakeyaml-1.33.jar": b"",
    }
    (root / "app.jar").write_bytes(encrypted(entries))
    inventory = collect(openssh, root, "java")
    assert [(p.name, p.version) for p in inventory.packages] == [("snakeyaml", "1.33")]
    assert inventory.unknowns == (
        Unknown("Java libraries", UnknownReason.INCOMPLETE, "1 Java archives could not be read"),
    )
