"""#99: which source files a kernel CVE is in, and which modules those go into."""

import asyncio
import io
import json
import tarfile
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from agent.advisories import (
    AdvisoryError,
    KernelCveClient,
    KernelCveStore,
    KernelCveUpdater,
    modules_of,
)
from agent.advisories.kernel_cve_client import URL

NOW = datetime(2026, 12, 22, 3, 0, tzinfo=UTC)


def cve(*files, **extra):
    affected = [{"programFiles": list(files)}, {"product": "Linux"}]
    return {"containers": {"cna": {"affected": affected}}, **extra}


def archive(records):
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as file:
        for name, record in records.items():
            content = record if isinstance(record, bytes) else json.dumps(record).encode()
            member = tarfile.TarInfo(f"vulns-master/{name}")
            member.size = len(content)
            file.addfile(member, io.BytesIO(content))
    return packed.getvalue()


RECORDS = {
    "cve/published/2021/CVE-2021-0001.json": cve("net/tipc/crypto.c", "net/tipc/crypto.c"),
    "cve/published/2021/CVE-2021-0001.mbox": b"not read",
    "cve/published/2021/CVE-2021-0002.json": cve("fs/ext4/inode.c", "fs/ext4/ext4.h"),
    # A path that is not plain makes the list incomplete, so none of it is kept.
    "cve/published/2021/CVE-2021-0003.json": cve("net/tipc/crypto.c", "../../etc/passwd"),
    "cve/published/2021/CVE-2021-0004.json": cve(),
    "cve/rejected/2021/CVE-2021-0005.json": cve("net/tipc/crypto.c"),
}


def client(content, seen=None, status=200):
    def answer(request):
        if seen is not None:
            seen.append(request)
        return httpx.Response(status, content=content)

    return KernelCveClient(httpx.MockTransport(answer))


def test_the_files_of_published_cves_are_read_from_one_archive():
    seen = []
    found = asyncio.run(client(archive(RECORDS), seen).fetch())
    assert found == {
        "CVE-2021-0001": ("net/tipc/crypto.c",),
        "CVE-2021-0002": ("fs/ext4/ext4.h", "fs/ext4/inode.c"),
    }
    [request] = seen
    assert str(request.url) == URL
    assert (request.method, request.content) == ("GET", b"")


@pytest.mark.parametrize(
    "content",
    [
        b"<html>",
        archive({}),
        archive(RECORDS)[:200],
        archive({"cve/published/2021/CVE-2021-0001.json": b"{"}),
        archive({"cve/published/2021/CVE-2021-0001.json": b"[]"}),
    ],
    ids=["not an archive", "empty", "cut", "not json", "another shape"],
)
def test_an_archive_that_cannot_be_read_is_an_advisory_error(content):
    with pytest.raises(AdvisoryError, match="cannot be read"):
        asyncio.run(client(content).fetch())


def test_a_failed_download_keeps_what_there_was_and_is_not_tried_at_every_scan(tmp_path, caplog):
    """It changes no verdict, so it never makes an update fail."""
    now = [NOW]
    store = KernelCveStore(tmp_path / "data" / "kernel.json")
    seen = []
    updater = KernelCveUpdater(client(archive(RECORDS), seen), store, lambda: now[0])
    assert (store.updated_at(), store.files("CVE-2021-0001")) == (None, ())
    asyncio.run(updater.update())
    assert (store.updated_at(), store.files("CVE-2021-0001")) == (NOW, ("net/tipc/crypto.c",))
    assert store.files("CVE-2021-0003") == ()

    now[0] += timedelta(days=6)
    asyncio.run(updater.update())
    assert len(seen) == 1, "kept for a week"

    now[0] += timedelta(days=2)
    failing = KernelCveUpdater(client(b"", seen, 503), store, lambda: now[0])
    asyncio.run(failing.update())
    asyncio.run(failing.update())
    assert len(seen) == 2
    assert "HTTP 503" in caplog.text
    assert store.files("CVE-2021-0001") == ("net/tipc/crypto.c",)
    now[0] += timedelta(hours=13)
    asyncio.run(failing.update())
    assert len(seen) == 3


@pytest.mark.parametrize(
    ("files", "modules"),
    [
        (["net/tipc/crypto.c"], {"tipc"}),
        (["net/sctp/input.c", "net/sctp/sm_sideeffect.c", "net/sctp/local.h"], {"sctp"}),
        (["fs/btrfs/inode.c", "fs/ext4/inode.c"], {"btrfs", "ext4"}),
        # With - in its file name, as the kernel writes it once it is loaded.
        (["arch/x86/kvm/vmx/vmx.c"], {"kvm_intel"}),
        # In the kernel itself, not known, or in what other code includes.
        (["net/ipv4/tcp_input.c"], None),
        (["net/tipc/crypto.c", "net/ipv4/tcp_input.c"], None),
        (["net/tipc/crypto.c", "include/net/sock.h"], None),
        (["net/tipc/crypto.c", "arch/x86/include/asm/io.h"], None),
        (["net/tipc/not_there.c"], None),
        (["net/tipc/crypto.h"], None),
        ([], None),
    ],
)
def test_files_are_named_by_module_only_if_all_of_them_are_in_modules(files, modules):
    assert modules_of(files) == (None if modules is None else frozenset(modules))
