"""The Ruby, PHP and .NET library searches, run by the OpenSSH test server on a tree of files.

The collectors' own tests give them what a search prints; these show that the searches print it.
"""

import asyncio
import json
from unittest.mock import create_autospec

from agent.access import OperatingSystem, RootReader, SshSession, Target
from agent.packages import COLLECTORS, Package
from agent.results import Unknown, UnknownReason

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
            target = Target(server, session, create_autospec(RootReader, instance=True))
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
