"""#99: the script that makes the table of kernel modules reads a release's build files."""

import importlib.util
from pathlib import Path

PATH = Path(__file__).parents[2] / "scripts/kernel_module_map.py"
spec = importlib.util.spec_from_file_location("kernel_module_map", PATH)
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)

FILES = {
    "net/Kconfig": "config TIPC\n\ttristate 'TIPC'\nconfig INET\n\tbool 'TCP/IP'\n"
    "config MIXED\n\ttristate\nmenuconfig PLAIN\n\ttristate 'x'\n",
    "net/Makefile": "obj-$(CONFIG_INET) += core.o both.o\nobj-$(CONFIG_PLAIN) += plain-one.o\n"
    "obj-$(CONFIG_MIXED) += both.o\nobj-$(CONFIG_TIPC) += tipc/\nobj-$(X)$(Y) += odd.o\n",
    "net/tipc/Makefile": "obj-$(CONFIG_TIPC) := tipc.o # the module\n"
    "tipc-y += addr.o \\\n\tlink.o\ntipc-$(CONFIG_INET) += udp.o\n",
}
SOURCES = ("core.c", "both.c", "plain-one.c", "odd.c", "alone.c")
TIPC = ("addr.c", "link.c", "udp.c", "tipc.h")


def test_only_what_every_release_builds_as_a_module_is_in_the_table(tmp_path, monkeypatch):
    def release(name, files):
        for path, text in files.items():
            (tmp_path / name / path).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name / path).write_text(text)
        listed = [f"net/{s}" for s in SOURCES] + [f"net/tipc/{s}" for s in TIPC]
        (tmp_path / f"{name}.list").write_text("\n".join([*files, *listed]))
        return str(tmp_path / name)

    monkeypatch.setattr(script, "OUT", tmp_path / "out.json")
    one = release("6.1", FILES)
    script.main([one])
    table = script.json.loads((tmp_path / "out.json").read_text())
    assert table["releases"] == ["6.1"]
    assert table["folders"] == {
        "net": {"plain_one": ["plain-one.c"]},
        "net/tipc": {"tipc": ["addr.c", "link.c", "udp.c"]},
    }
    # Another release builds one of them into the kernel.
    built_in = FILES | {"net/Makefile": "obj-y += plain-one.o\n"}
    script.main([one, release("7.4", built_in)])
    table = script.json.loads((tmp_path / "out.json").read_text())
    assert list(table["folders"]) == ["net/tipc"]
