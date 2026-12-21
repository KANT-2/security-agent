"""CHK-01: what nginx uses, worked out from settings files the real command reads."""

import asyncio
import subprocess
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, RootReader, SshSession, Target, commands
from agent.probes import FactSpec, FactType
from agent.probes.nginx_directive import NginxDirective
from agent.probes.nginx_files import NginxFiles
from agent.probes.nginx_probe import NGINX_KEYS, NginxProbe
from agent.probes.nginx_settings import NginxSettings
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA")
PASSWORD = "not-a-real-password"
MAIN = "/etc/nginx/nginx.conf"
# As Debian's package has it, shortened.
DEBIAN = """user www-data;
include /etc/nginx/modules-enabled/*.conf;
events { worker_connections 768; }
http {
    types_hash_max_size 2048; # server_tokens off;
    include /etc/nginx/mime.types;
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
"""
MIME = "types { text/html html htm; video/mp4 mp4; }\n"
# Debian's snippets/fastcgi-php.conf, which looks whether the file is there.
SNIPPET = r"""fastcgi_split_path_info ^(.+?\.php)(/.*)$;
try_files $fastcgi_script_name =404;
set $path_info $fastcgi_path_info;
fastcgi_param PATH_INFO $path_info;
include fastcgi.conf;
"""
PARAMETERS = "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n"
SPLIT = r"fastcgi_split_path_info ^(.+?\.php)(/.*)$;"
INFO = "fastcgi_param PATH_INFO $fastcgi_path_info;"
PASS = "fastcgi_pass unix:/run/php/php-fpm.sock;"


class FakeServer:
    """Runs the command on this computer, on the files of `folder`."""

    def __init__(self, folder, monkeypatch, files):
        self.folder = folder
        for path, text in files.items():
            file = folder / path.lstrip("/")
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text.replace(" /etc/", f" {folder}/etc/"))
        monkeypatch.setattr(commands, "NGINX_CONF", f"{folder}{MAIN}")
        places = tuple(f"{folder}{place}" for place in commands.NGINX_PLACES)
        monkeypatch.setattr(commands, "NGINX_PLACES", places)
        self.results = []

    async def run(self, command):
        done = await asyncio.to_thread(
            subprocess.run, list(command.arguments), capture_output=True, text=True, check=False
        )
        self.results.append(CommandResult(done.returncode, done.stdout, done.stderr))
        return self.results[-1]


def fact(key):
    return FactSpec(f"nginx.{key}", "nginx", "", NGINX_KEYS[key], key)


def read(session, spec):
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    return asyncio.run(NginxProbe().read(target, spec))


def unknown(session, spec):
    with pytest.raises(UnknownError) as raised:
        read(session, spec)
    return raised.value.unknown


def http(text, **files):
    """What nginx uses with `text` in its http block and other files in /etc/nginx."""
    texts = {MAIN: f"events {{}}\nhttp {{\n{text}\n}}\n"}
    texts |= {f"/etc/nginx/{name.replace('__', '.')}": text for name, text in files.items()}
    return NginxSettings.work_out(NginxFiles(texts))


def test_the_files_of_a_server_are_followed_as_nginx_does(tmp_path, monkeypatch):
    """Through patterns, links and files included in a location."""
    server = FakeServer(
        tmp_path,
        monkeypatch,
        {
            MAIN: DEBIAN,
            "/etc/nginx/mime.types": MIME,
            "/etc/nginx/fastcgi.conf": PARAMETERS,
            "/etc/nginx/snippets/fastcgi-php.conf": SNIPPET,
            "/etc/nginx/conf.d/off.conf.bak": "http2_max_concurrent_streams 9000;",
            "/etc/nginx/sites-available/shop": "server { listen 443 ssl http2;"
            " http2_max_concurrent_streams 256; location /films { mp4; }"
            r" location ~ \.php$ { include snippets/fastcgi-php.conf; " + PASS + " } }",
        },
    )
    enabled = tmp_path / "etc/nginx/sites-enabled"
    enabled.mkdir()
    (enabled / "shop").symlink_to("../sites-available/shop")
    assert {key: read(server, fact(key)) for key in NGINX_KEYS} == {
        "mp4": True,
        "http2": True,
        "http2_max_concurrent_streams": 256,
        "php_unchecked_path_info": False,
    }


def test_only_the_value_of_the_key_leaves_the_probe(tmp_path, monkeypatch, caplog):
    """CHK-06: a password elsewhere in the settings is in neither the value, the logs nor any
    error, also where the settings are broken."""
    caplog.set_level("DEBUG")
    header = f'proxy_set_header Authorization "Basic {PASSWORD}";'
    server = FakeServer(
        tmp_path, monkeypatch, {MAIN: f"http {{ server {{ listen 80; {header} }} }}"}
    )
    values = [read(server, fact(key)) for key in NGINX_KEYS]
    assert values == [False, False, 128, False]
    assert PASSWORD in server.results[0].stdout
    messages = []
    for broken in (
        f'http {{ server {{ {header} x "{PASSWORD}',
        f"http {{ http2 {PASSWORD}; }}",
        f"http {{ http2_max_concurrent_streams {PASSWORD}; }}",
        f"http {{ include {PASSWORD}; }}",
        f"{PASSWORD} {{",
    ):
        (tmp_path / MAIN.lstrip("/")).write_text(broken)
        messages.append(repr(unknown(server, fact("http2"))))
    assert PASSWORD not in "".join(messages) + caplog.text


def test_files_that_may_hold_secrets_are_not_read(tmp_path, monkeypatch):
    """CHK-06: by their name or by that of the file a link leads to. An include of one is
    unknown."""
    secrets = [
        "/etc/nginx/ssl/site.key",
        "/etc/nginx/ssl/site.pem",
        "/etc/nginx/ssl/site.key.old",
        "/etc/nginx/.htpasswd",
        "/etc/nginx/modules/a.so",
        "/srv/app/.env",
    ]
    server = FakeServer(
        tmp_path,
        monkeypatch,
        {MAIN: "http { include conf.d/*.conf; }", "/etc/nginx/conf.d/a.conf": "server {}"}
        | dict.fromkeys(secrets, PASSWORD),
    )
    assert read(server, fact("mp4")) is False
    (tmp_path / "etc/nginx/conf.d/env.conf").symlink_to(tmp_path / "srv/app/.env")
    assert unknown(server, fact("mp4")).detail == "an included file could not be read"
    assert not any(PASSWORD in result.stdout for result in server.results)
    # The script judges by a pattern of the shell, the folder of this test in front of it.
    assert all(f"\x1e-{tmp_path}{path}\n" in server.results[-1].stdout for path in secrets[:5])


def test_a_server_without_nginx_settings_is_unknown(tmp_path, monkeypatch):
    """CHK-04: nginx may be installed somewhere else, so nothing is said to be off."""
    found = unknown(FakeServer(tmp_path, monkeypatch, {}), fact("mp4"))
    assert found.reason is UnknownReason.NOT_COLLECTED
    assert found.detail.startswith("there is no ")


def test_what_was_found_holds_though_a_file_could_not_be_read(tmp_path, monkeypatch):
    """CHK-04: but nothing is said not to be there, and no number to be the largest."""
    files = {
        MAIN: "http { include conf.d/*.conf; }",
        "/etc/nginx/conf.d/a.conf": "server { listen 443 http2; }",
        "/etc/nginx/conf.d/b.conf": "server { location / { mp4; } }",
    }
    server = FakeServer(tmp_path, monkeypatch, files)
    (tmp_path / "etc/nginx/conf.d/b.conf").chmod(0)
    assert read(server, fact("http2")) is True
    for key in ("mp4", "http2_max_concurrent_streams", "php_unchecked_path_info"):
        found = unknown(server, fact(key))
        assert (found.reason, found.detail) == (
            UnknownReason.INCOMPLETE,
            "an included file could not be read",
        )


def test_a_folder_that_cannot_be_listed_is_not_empty(tmp_path, monkeypatch):
    files = {MAIN: "http { include conf.d/*.conf; }", "/etc/nginx/conf.d/a.conf": "server {}"}
    server = FakeServer(tmp_path, monkeypatch, files)
    folder = tmp_path / "etc/nginx/conf.d"
    folder.chmod(0)
    try:
        assert unknown(server, fact("mp4")).reason is UnknownReason.INCOMPLETE
    finally:
        folder.chmod(0o755)


def test_a_link_to_a_site_the_account_cannot_reach_is_not_passed_over(tmp_path, monkeypatch):
    """A link that leads nowhere is, as nginx itself would not start with it."""
    files = {
        MAIN: "http { include sites-enabled/*; }",
        "/etc/nginx/sites-enabled/a": "server {}",
        "/home/app/site.conf": "server { location / { mp4; } }",
    }
    server = FakeServer(tmp_path, monkeypatch, files)
    enabled = tmp_path / "etc/nginx/sites-enabled"
    (enabled / "gone").symlink_to("../nowhere")
    assert read(server, fact("mp4")) is False
    (enabled / "app").symlink_to(tmp_path / "home/app/site.conf")
    assert read(server, fact("mp4")) is True
    (tmp_path / "home").chmod(0)
    try:
        assert unknown(server, fact("mp4")).reason is UnknownReason.INCOMPLETE
    finally:
        (tmp_path / "home").chmod(0o755)


def test_files_too_many_or_too_large_are_not_passed_over(tmp_path, monkeypatch):
    files = {MAIN: "http { include conf.d/*.conf; }", "/etc/nginx/conf.d/a.conf": "server {}"}
    server = FakeServer(tmp_path, monkeypatch, files)
    assert read(server, fact("mp4")) is False
    with monkeypatch.context() as changed:
        changed.setattr(commands, "NGINX_FILES", 1)
        assert unknown(server, fact("mp4")).reason in (
            UnknownReason.INCOMPLETE,
            UnknownReason.COLLECTION_FAILED,
        )
    large = tmp_path / "etc/nginx/conf.d/a.conf"
    large.write_text("#" * (commands.NGINX_FILE_BYTES + 1))
    assert unknown(server, fact("mp4")).reason is UnknownReason.INCOMPLETE


@pytest.mark.parametrize(
    ("text", "used"),
    [
        ("server { listen 443 ssl http2; }", True),
        ("server { listen 443 ssl; http2 on; }", True),
        ("http2 on; server { listen 443 ssl; }", True),
        ("http2 on; server { listen 443 ssl; http2 off; }", False),
        ("http2 on; server { http2 off; } server { listen 80; }", True),
        ("server { listen 443 ssl; }", False),
        # Neither a comment nor a word of another directive turns it on.
        ("server { listen 80; # http2 on;\n add_header x http2; }", False),
        ("server { listen 80; add_header x 'http2 on; mp4;'; }", False),
        ("http2 on;", False),
    ],
)
def test_http2_is_on_if_a_server_takes_it(text, used):
    assert http(text).http2 is used


@pytest.mark.parametrize(
    ("text", "most"),
    [
        ("server { listen 443 http2; }", 128),
        ("http2_max_concurrent_streams 32; server {}", 32),
        (
            "http2_max_concurrent_streams 32; server {} server { http2_max_concurrent_streams 9; }",
            32,
        ),
        ("http2_max_concurrent_streams 32; server { http2_max_concurrent_streams 512; }", 512),
        ("http2_max_concurrent_streams 999; server { http2_max_concurrent_streams 64; }", 64),
        ("http2_max_concurrent_streams 64;", 64),
    ],
)
def test_the_most_streams_are_those_of_the_servers(text, most):
    assert http(text).http2_max_concurrent_streams == most


@pytest.mark.parametrize(
    ("text", "used"),
    [
        ("server { location /v/ { mp4; } }", True),
        ("server { location / { location ~ \\.mp4$ { mp4; } } }", True),
        ("types { video/mp4 mp4; } server { location / { mp4_buffer_size 1m; } }", False),
        ("map $uri $x { mp4 1; } server { location /mp4 { } }", False),
    ],
)
def test_mp4_is_used_where_a_location_says_so(text, used):
    assert http(text).mp4 is used


@pytest.mark.parametrize(
    ("server", "unchecked"),
    [
        (f"location ~ [^/]\\.php(/|$) {{ {SPLIT} {INFO} {PASS} }}", True),
        # Without the split, or without PATH_INFO, PHP-FPM gets no such path.
        (f"location ~ \\.php$ {{ {INFO} {PASS} }}", False),
        (f"location ~ \\.php$ {{ {SPLIT} {PASS} }}", False),
        (f'location ~ \\.php$ {{ {SPLIT} fastcgi_param PATH_INFO ""; {PASS} }}', False),
        # Looking whether the file is there, in each way to do it.
        (
            f"location ~ \\.php {{ {SPLIT} {INFO} try_files $fastcgi_script_name =404; {PASS} }}",
            False,
        ),
        (
            (
                f"location ~ \\.php {{ {SPLIT} {INFO} {PASS}"
                " if (!-f $document_root$fastcgi_script_name) { return 404; } }"
            ),
            False,
        ),
        (
            (
                "if (!-e $request_filename) { rewrite ^ /index.php last; }"
                f" location ~ \\.php {{ {SPLIT} {INFO} {PASS} }}"
            ),
            False,
        ),
        # try_files of a block around does not hold for the location inside.
        (
            f"location / {{ try_files $uri =404; location ~ \\.php {{ {SPLIT} {INFO} {PASS} }} }}",
            True,
        ),
        (f"try_files $uri =404; location ~ \\.php {{ {SPLIT} {INFO} {PASS} }}", True),
        # Both come from around, unless the location has parameters of its own.
        (f"{SPLIT} {INFO} location ~ \\.php {{ {PASS} }}", True),
        (f"{SPLIT} {INFO} location ~ \\.php {{ fastcgi_param A b; {PASS} }}", False),
        (f"{SPLIT} {INFO} location ~ \\.php {{ include params; {PASS} }}", False),
        (f"location ~ \\.php {{ {SPLIT} {INFO} if ($x) {{ {PASS} }} }}", True),
        (f"location ~ \\.php {{ {SPLIT} {INFO} proxy_pass http://php; }}", False),
    ],
)
def test_php_fpm_gets_paths_no_one_checked(server, unchecked):
    """CVE-2019-11043, as PHP's bug 78599 tells the conditions."""
    found = http(f"server {{ {server} }}", params=PARAMETERS)
    assert found.complete
    assert found.php_unchecked_path_info is unchecked


@pytest.mark.parametrize(
    ("include", "complete"),
    [
        ("include conf.d/*.conf;", True),
        # A pattern may find nothing, where the folder is one that is read.
        ("include /etc/nginx/absent/*.conf;", True),
        ("include /etc/nginx/../nginx/conf.d/*.conf;", True),
        ("include /srv/app/*.conf;", False),
        ("include /etc/nginx-extra/*.conf;", False),
        ("include /etc/nginx/1/2/3/4/5/6/7/*.conf;", False),
        ("include conf.d/absent.conf;", False),
        ("include /srv/app/nginx.conf;", False),
        ("include conf.d/$host.conf;", False),
    ],
)
def test_an_include_that_was_not_read_leaves_it_incomplete(include, complete):
    found = http(include, conf__d="")
    assert found.complete is complete


def test_patterns_bring_files_in_the_order_of_their_names():
    files = NginxFiles(
        {f"/etc/nginx/{name}": name for name in ("d/b.conf", "d/.c.conf", "d/a.conf", "d/e/f.conf")}
    )
    assert files.included("d/*.conf") == (["d/a.conf", "d/b.conf"], True)
    assert files.included("d/.*.conf") == (["d/.c.conf"], True)
    assert files.included("*/[a-f].conf") == (["d/a.conf", "d/b.conf"], True)


def test_what_is_outside_the_http_block_does_not_matter():
    """RHEL's nginx.conf includes modules, which hold no http settings."""
    texts = {MAIN: "include /opt/modules/*.conf;\nhttp { server {} }\nstream { server {} }"}
    assert NginxSettings.work_out(NginxFiles(texts)) == NginxSettings()
    texts = {MAIN: "include /opt/http.conf;"}
    assert not NginxSettings.work_out(NginxFiles(texts)).complete


@pytest.mark.parametrize(
    ("text", "words"),
    [
        ("a b;c 'd e' \"f;{}#\";", [("a", "b"), ("c", "d e", "f;{}#")]),
        ("a \"b\\\"c\" '\\'' d\\;e;", [("a", 'b"c', "'", "d\\;e")]),
        ("a ${b}c $d;", [("a", "${b}c", "$d")]),
        ("a b#c d}e; # f;\n", [("a", "b#c", "d}e")]),
        ('if ($a = "b"){}', [("if", "($a", "=", "b", ")")]),
        ("a\n\tb\r\n;", [("a", "b")]),
        ("", []),
    ],
)
def test_words_are_split_as_nginx_splits_them(text, words):
    """ngx_conf_read_token of nginx 1.28."""
    assert [(d.name, *d.arguments) for d in NginxDirective.parse(text)] == words


@pytest.mark.parametrize(
    "text",
    [
        "listen",
        "a {",
        "a { b }",
        "}",
        ";",
        "{}",
        'a "b"c;',
        'a "b;',
        "a { b; } }",
        "a\\",
        "a { " * 60,
    ],
)
def test_what_nginx_would_not_take_is_refused(text):
    with pytest.raises(ValueError) as raised:
        NginxDirective.parse(text)
    assert text not in str(raised.value)


def test_blocks_of_lua_are_passed_over():
    """Their braces need not match where they are in strings, comments and long brackets."""
    lua = """content_by_lua_block {
        local t = { a = "}", b = '}' } -- }
        --[[ } ]] local s = [==[ } ]] ]==] if t[1] - 2 then ngx.say("mp4;") end
    }"""
    [block, after] = NginxDirective.parse(f"{lua} mp4;")
    assert (block.name, block.block) == ("content_by_lua_block", None)
    assert after.name == "mp4"
    for broken in ("a_by_lua_block { [[ }", "a_by_lua_block { { }", "a_by_lua_block { ' }"):
        with pytest.raises(ValueError):
            NginxDirective.parse(broken)


def test_settings_made_to_keep_the_agent_busy_are_given_up():
    """SEC-06: a server that was taken over writes them."""
    loop = NginxFiles({MAIN: "http { include a; }", "/etc/nginx/a": "include a;"})
    with pytest.raises(ValueError):
        NginxSettings.work_out(loop)
    wide = {f"/etc/nginx/d/{n}": "include e/*;" * 50 for n in range(100)}
    wide |= {f"/etc/nginx/e/{n}": "" for n in range(100)}
    with pytest.raises(ValueError, match="too many includes"):
        NginxSettings.work_out(NginxFiles({MAIN: "http { include d/*; include d/*; }"} | wide))
    for text in ("[[" * 100_000, '"' * 200_001, "--[[" * 50_000):
        with pytest.raises(ValueError):
            NginxDirective.parse("a_by_lua_block {" + text)


def test_other_settings_are_refused():
    session = create_autospec(SshSession, instance=True)
    spec = FactSpec("nginx.x", "nginx", "", FactType.TEXT, "ssl_certificate_key", reason="r")
    assert unknown(session, spec).detail == "not an nginx setting"
    session.run.assert_not_called()


def test_output_that_is_not_the_scripts_is_unknown():
    for output in ("server {}", "\x1e?/etc/x\n", "before\x1e+/etc/x\n"):
        with pytest.raises(UnknownError):
            NginxFiles.parse(output)
