"""CHK-03: checks of real vulnerabilities and settings, written to try the language (2026-12-21).

Names and values of facts that are not in the catalog yet are assumed. Where each condition comes
from is in docs/design/check-language.md."""

import importlib.util
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agent.checks import Author, Check
from agent.probes import FactSpec, FactType
from agent.results import Status, UnknownError
from agent.snapshots import Snapshot

WHEN = datetime(2026, 12, 21, tzinfo=UTC)
CHOICES = {
    "sshd.permit_root_login": (
        "yes",
        "prohibit-password",
        "without-password",
        "forced-commands-only",
        "no",
    ),
    "samba.server_schannel": ("yes", "no", "auto"),
    "named.dnssec_validation": ("yes", "no", "auto"),
}
TYPES = {
    "sshd.permit_root_login": FactType.CHOICE,
    "sshd.password_authentication": FactType.BOOLEAN,
    "telnet.port_open": FactType.BOOLEAN,
    "etc.shadow.mode": FactType.NUMBER,
    "etc.shadow.owner": FactType.TEXT,
    "etc.hosts_equiv.exists": FactType.BOOLEAN,
    "etc.hosts_equiv.mode": FactType.NUMBER,
    "sshd.login_grace_time": FactType.NUMBER,
    "sshd.ciphers": FactType.TEXT,
    "sshd.macs": FactType.TEXT,
    "samba.fruit_default_options": FactType.BOOLEAN,
    "samba.nt_pipe_support": FactType.BOOLEAN,
    "samba.server_schannel": FactType.CHOICE,
    "kernel.unprivileged_userns": FactType.BOOLEAN,
    "usr.bin.pkexec.exists": FactType.BOOLEAN,
    "usr.bin.pkexec.mode": FactType.NUMBER,
    "sudo.pwfeedback": FactType.BOOLEAN,
    "sudo.runas_all_but_root": FactType.BOOLEAN,
    "ajp.port_open": FactType.BOOLEAN,
    "tomcat.ajp_secret_required": FactType.BOOLEAN,
    "tomcat.default_servlet_readonly": FactType.BOOLEAN,
    "tomcat.partial_put": FactType.BOOLEAN,
    "httpd.root_denied": FactType.BOOLEAN,
    "nginx.mp4": FactType.BOOLEAN,
    "nginx.http2": FactType.BOOLEAN,
    "nginx.http2_max_concurrent_streams": FactType.NUMBER,
    "nginx.php_unchecked_path_info": FactType.BOOLEAN,
    "cups_browsed.running": FactType.BOOLEAN,
    "net.ipv4.tcp_sack": FactType.NUMBER,
    "kernel.unprivileged_bpf_disabled": FactType.NUMBER,
    "kernel.modules": FactType.TEXT,
    "kernel.modules_blocked": FactType.TEXT,
    "named.dnssec_validation": FactType.CHOICE,
}
LISTS = {
    "sshd.ciphers",
    "sshd.macs",
    "kernel.modules",
    "kernel.modules_blocked",
}
CHECKS = [
    (
        "root logs in over SSH with a password",
        'fact("sshd.permit_root_login") == "yes" && fact("sshd.password_authentication")',
        {"sshd.permit_root_login": "yes", "sshd.password_authentication": True},
        {"sshd.permit_root_login": "no", "sshd.password_authentication": True},
    ),
    (
        "telnet is open",
        'fact("telnet.port_open")',
        {"telnet.port_open": True},
        {"telnet.port_open": False},
    ),
    (
        "/etc/shadow is open to others",
        'fact("etc.shadow.owner") != "root" || fact("etc.shadow.mode").hasAnyBit(0o137)',
        {"etc.shadow.owner": "root", "etc.shadow.mode": 0o644},
        {"etc.shadow.owner": "root", "etc.shadow.mode": 0o640},
    ),
    (
        "/etc/hosts.equiv is open to others",
        'fact("etc.hosts_equiv.exists") && fact("etc.hosts_equiv.mode").hasAnyBit(0o177)',
        {"etc.hosts_equiv.exists": True, "etc.hosts_equiv.mode": 0o644},
        {"etc.hosts_equiv.exists": False},
    ),
    (
        "CVE-2024-6387 regreSSHion",
        'fact("sshd.login_grace_time") != 0',
        {"sshd.login_grace_time": 120},
        {"sshd.login_grace_time": 0},
    ),
    (
        "CVE-2023-48795 Terrapin",
        """let ciphers = fact("sshd.ciphers");
let macs = fact("sshd.macs");
ciphers.any(c => c == "chacha20-poly1305@openssh.com")
  || (ciphers.any(c => c in ["3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc"])
      && macs.any(m => m in ["hmac-sha1-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "umac-64-etm@openssh.com", "umac-128-etm@openssh.com"]))""",
        {"sshd.ciphers": ("aes256-ctr", "aes128-cbc"), "sshd.macs": ("umac-64-etm@openssh.com",)},
        {"sshd.ciphers": ("aes256-ctr",), "sshd.macs": ("umac-64-etm@openssh.com",)},
    ),
    (
        "CVE-2021-44142 vfs_fruit",
        'fact("samba.fruit_default_options")',
        {"samba.fruit_default_options": True},
        {"samba.fruit_default_options": False},
    ),
    (
        "CVE-2017-7494 SambaCry",
        'fact("samba.nt_pipe_support")',
        {"samba.nt_pipe_support": True},
        {"samba.nt_pipe_support": False},
    ),
    (
        "CVE-2020-1472 Zerologon in Samba",
        'fact("samba.server_schannel") != "yes"',
        {"samba.server_schannel": "auto"},
        {"samba.server_schannel": "yes"},
    ),
    (
        "CVE-2024-1086 nf_tables",
        'fact("kernel.unprivileged_userns")',
        {"kernel.unprivileged_userns": True},
        {"kernel.unprivileged_userns": False},
    ),
    (
        "CVE-2023-32233 nf_tables",
        'fact("kernel.unprivileged_userns")',
        {"kernel.unprivileged_userns": True},
        {"kernel.unprivileged_userns": False},
    ),
    (
        "CVE-2022-0185 fs_context",
        'fact("kernel.unprivileged_userns")',
        {"kernel.unprivileged_userns": True},
        {"kernel.unprivileged_userns": False},
    ),
    (
        "CVE-2021-4034 pkexec",
        'fact("usr.bin.pkexec.exists") && fact("usr.bin.pkexec.mode").hasAnyBit(0o4000)',
        {"usr.bin.pkexec.exists": True, "usr.bin.pkexec.mode": 0o4755},
        {"usr.bin.pkexec.exists": False},
    ),
    (
        "CVE-2019-18634 sudo pwfeedback",
        'fact("sudo.pwfeedback")',
        {"sudo.pwfeedback": True},
        {"sudo.pwfeedback": False},
    ),
    (
        "CVE-2019-14287 sudo runas",
        'fact("sudo.runas_all_but_root")',
        {"sudo.runas_all_but_root": True},
        {"sudo.runas_all_but_root": False},
    ),
    (
        "CVE-2020-1938 Ghostcat",
        'fact("ajp.port_open") && !fact("tomcat.ajp_secret_required")',
        {"ajp.port_open": True, "tomcat.ajp_secret_required": False},
        {"ajp.port_open": False},
    ),
    (
        "CVE-2025-24813 Tomcat PUT",
        '!fact("tomcat.default_servlet_readonly") && fact("tomcat.partial_put")',
        {"tomcat.default_servlet_readonly": False, "tomcat.partial_put": True},
        {"tomcat.default_servlet_readonly": True, "tomcat.partial_put": True},
    ),
    (
        "CVE-2021-41773/42013 httpd",
        '!fact("httpd.root_denied")',
        {"httpd.root_denied": False},
        {"httpd.root_denied": True},
    ),
    ("CVE-2022-41741 nginx mp4", 'fact("nginx.mp4")', {"nginx.mp4": True}, {"nginx.mp4": False}),
    (
        "CVE-2023-44487 HTTP/2 reset",
        'fact("nginx.http2") && fact("nginx.http2_max_concurrent_streams") > 128',
        {"nginx.http2": True, "nginx.http2_max_concurrent_streams": 1000},
        {"nginx.http2": False},
    ),
    (
        "CVE-2019-11043 php-fpm",
        'fact("nginx.php_unchecked_path_info")',
        {"nginx.php_unchecked_path_info": True},
        {"nginx.php_unchecked_path_info": False},
    ),
    (
        "CVE-2024-47176 cups-browsed",
        'fact("cups_browsed.running")',
        {"cups_browsed.running": True},
        {"cups_browsed.running": False},
    ),
    (
        "CVE-2019-11477 SACK Panic",
        'fact("net.ipv4.tcp_sack") != 0',
        {"net.ipv4.tcp_sack": 1},
        {"net.ipv4.tcp_sack": 0},
    ),
    (
        "CVE-2022-23222 BPF verifier",
        'fact("kernel.unprivileged_bpf_disabled") == 0',
        {"kernel.unprivileged_bpf_disabled": 0},
        {"kernel.unprivileged_bpf_disabled": 2},
    ),
    (
        "CVE-2021-43267 TIPC",
        'fact("kernel.modules").any(m => m == "tipc")',
        {"kernel.modules": ("tipc", "ext4")},
        {"kernel.modules": ("ext4",)},
    ),
    (
        "CVE-2017-6074 DCCP",
        'fact("kernel.modules").any(m => m == "dccp") || !fact("kernel.modules_blocked").any(m => m == "dccp")',
        {"kernel.modules": ("ext4",), "kernel.modules_blocked": ()},
        {"kernel.modules": ("ext4",), "kernel.modules_blocked": ("dccp",)},
    ),
    (
        "CVE-2023-50387 KeyTrap",
        'fact("named.dnssec_validation") != "no"',
        {"named.dnssec_validation": "auto"},
        {"named.dnssec_validation": "no"},
    ),
]


def catalog():
    return [
        FactSpec(
            name, "file", "/x", kind, choices=CHOICES.get(name, ()), many=name in LISTS, reason="x"
        )
        for name, kind in TYPES.items()
    ]


@pytest.mark.parametrize(
    ("source", "vulnerable", "safe"), [c[1:] for c in CHECKS], ids=[c[0] for c in CHECKS]
)
def test_check_tells_a_vulnerable_server_from_a_safe_one(language, source, vulnerable, safe):
    """What is not read stays out of the safe examples, as on a server without the program."""
    check = Check("tried", source, Author.ADMIN, version=2)
    judge = language(*catalog())
    judge.validate(source, {spec.name: spec for spec in catalog()})
    for facts, status in ((vulnerable, Status.VULNERABLE), (safe, Status.OK)):
        result = judge.evaluate(check, Snapshot("web1", WHEN, facts=facts))
        assert (result.server, result.check, result.status, result.version) == (
            "web1",
            "tried",
            status,
            2,
        )
    with pytest.raises(UnknownError):
        judge.evaluate(check, Snapshot("web1", WHEN))


def test_facts_there_are_have_the_shape_the_checks_were_written_for():
    """Checks of seventeen vulnerabilities can run with the catalog of 2026-12-21 (CHK-06)."""
    shapes = {}
    for name in ("0017_first_fact_catalog", "0028_kernel_facts", "0030_program_settings"):
        path = Path(__file__).parents[2] / f"migrations/versions/{name}.py"
        spec = importlib.util.spec_from_file_location(f"written_{name}", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        # 0028 says whether an entry is a list where the others have its choices.
        shapes |= {entry[0]: (entry[3], entry[5] is True) for entry in module.ENTRIES}
    for name in TYPES.keys() & shapes.keys():
        assert shapes[name] == (TYPES[name].value, name in LISTS), name
    runnable = [
        title
        for title, source, _, _ in CHECKS
        if set(re.findall(r'fact\("([^"]+)"\)', source)) <= shapes.keys()
    ]
    assert sum(title.startswith("CVE-") for title in runnable) == 17
    assert len(runnable) == 21
