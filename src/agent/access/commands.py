"""The complete list of commands that may run on a server (SEC-01).

All of them only read. Give each a time limit (SEC-03). Arguments come only from the fact catalog and
the server registration, never from checks or the model (CHK-06).
"""

import re
import shlex
from collections.abc import Iterable

from agent.access.read_command import ReadCommand
from agent.access.secret_paths import SECRET_PATHS

# The time limit of reading the operating system, which the connection test also runs (SEC-03).
OS_RELEASE_TIMEOUT_SECONDS = 10.0

# The time limit of listing the installed packages. rpm can be slow when another rpm process holds
# its database (SEC-03).
PACKAGES_TIMEOUT_SECONDS = 60.0

# The time limit of listing software outside the package managers. It asks the package manager who
# owns each name it finds (SEC-03).
UNMANAGED_TIMEOUT_SECONDS = 30.0

# How long each library search may take (VUL-03). Places it has not reached by then are reported.
LIBRARY_SEARCH_SECONDS = 300

# The most a library search may print, in bytes (SEC-06). The searches that read files print up to
# 1 MiB of each, and a server with many projects has tens of thousands of small ones.
LIBRARY_SEARCH_OUTPUT = 64 * 1024 * 1024

# The most entries the Java search prints of one archive: jars inside it and pom.properties files
# (VUL-03, a proposal). A Spring Boot application holds a few hundred jars; past this the archive is
# marked as cut.
JAVA_ARCHIVE_ENTRIES = 1000
# The most bytes read of one pom.properties, which Maven writes in a few hundred (VUL-03).
JAVA_PROPERTIES_BYTES = 65_536
# The most characters of a name inside an archive that the Java search prints. Longer ones are
# counted as skipped: no jar has such a name, and the place must fit in a snapshot (Package).
JAVA_ENTRY_NAME = 1_000
# The most memory, in KiB, of the grep that looks through a jar inside an archive (VUL-03, a
# proposal). It holds one line at a time, and a jar packed from gigabytes of one letter is one line.
JAVA_GREP_MEMORY = 262_144
# The most groups printed of one jar inside an archive (VUL-03, a proposal). A jar has one; more
# come from a jar that has other libraries of its own name merged into it.
JAVA_JAR_GROUPS = 10
# Where distributions install Java libraries and JDKs (VUL-03, decided 2026-12-22). Their package
# managers list them, and the Java search does not read them.
JAVA_DISTRIBUTION_PLACES = ("/usr/share/java/", "/usr/share/maven-repo/", "/usr/lib/jvm/")

# The time limit of reading what tells whether a snapshot can still be trusted: the server's clock,
# its boot and its package database (CHK-06, SEC-03).
SERVER_STATE_TIMEOUT_SECONDS = 10.0

# The time limit of reading the login records or sshd's authentication records, which may hold
# months of entries (SEC-03).
LOGINS_TIMEOUT_SECONDS = 30.0

# The programs run as root, by the absolute paths the sudo rules name (SRV-05). sudo runs the
# path it is given, so none of them is looked up in the scan account's PATH. They are where
# Debian, Ubuntu and RHEL put them; a server that has them elsewhere reads as root required.
SSHD = "/usr/sbin/sshd"
JOURNALCTL = "/usr/bin/journalctl"
STAT = "/usr/bin/stat"

# A file path a sudo rule can name as it is: no space, and nothing sudo reads as a separator or a
# pattern. Files read as root are named in their own rules, so only such paths can be.
SUDO_PATH = re.compile(r"/[A-Za-z0-9._+/-]*")

# How long one command run as root may take.
ROOT_FILE_TIMEOUT_SECONDS = 10.0

# How long reading the package lists of all containers may take: a walk over all of their folders, as
# long as a library search. Asking for their names takes less (#200, SEC-03).
CONTAINERS_TIMEOUT_SECONDS = 300.0
CONTAINER_NAMES_TIMEOUT_SECONDS = 30.0

# Where the roots of running containers are mounted: Docker's overlay2 driver, Docker with
# containerd's image store, containerd itself, as under Kubernetes, and Podman run by root.
DOCKER_LAYERS = "/var/lib/docker/overlay2"
DOCKER_ROOTS = "/var/lib/docker/rootfs/overlayfs"
CONTAINERD_TASKS = "/run/containerd/io.containerd.runtime.v2.task"
PODMAN_LAYERS = "/var/lib/containers/storage/overlay"
CONTAINER_STORES = (DOCKER_LAYERS, DOCKER_ROOTS, CONTAINERD_TASKS, PODMAN_LAYERS)
# Where Docker keeps which mounted root is of which container.
DOCKER_MOUNTS = "/var/lib/docker/image/overlay2/layerdb/mounts"

# The programs that read of containers as root, by the paths distributions put them at.
GREP = "/usr/bin/grep"
FIND = "/usr/bin/find"
DOCKER = "/usr/bin/docker"
PODMAN = "/usr/bin/podman"
_CONTAINER_FORMAT = "{{.ID}}%{{.Names}}%{{.Image}}"

# What lines grep keeps: of dpkg's status, of apk's database, and of os-release.
_PACKAGE_KEYS = (
    *("^Package:", "^Status:", "^Source:", "^Version:"),
    *("^P:", "^V:", "^o:"),
    *("^ID=", "^VERSION_ID="),
)
# Folders below which no package list is, by name, so that the walk is short (SEC-03). diff and work
# are the layers of overlay file systems.
_NO_PACKAGE_LISTS = (
    *("diff", "work", "proc", "sys", "dev", "run", "tmp", "home", "root", "opt", "srv", "mnt"),
    *("media", "boot", "share", "bin", "sbin", "include", "local", "libexec", "src", "cache"),
    *("log", "info", "modules", "node_modules", "python3", "jvm"),
    *("x86_64-linux-gnu", "aarch64-linux-gnu"),
)

# How long reading a file's attributes or a service's state may take.
STATUS_TIMEOUT_SECONDS = 10.0

# The attributes of a file as `stat -c` prints them, the same as the scan account and as root:
# the permission bits in octal, the owner's and group's numbers and names, and the kind of file.
# GNU and BusyBox stat both have these. A name that cannot be found is printed UNKNOWN.
FILE_STATUS_FORMAT = "%a %u %g %U %G %F"

# A service name as systemd and OpenRC write them. Never an option: it cannot start with `-`.
SERVICE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9@._:-]{0,254}")

# The name of a kernel setting as sysctl writes it, such as net.ipv4.tcp_sack. Each part between
# the dots is a folder or file under /proc/sys, so none can lead out of it.
KERNEL_SETTING = re.compile(r"[a-z][a-z0-9_-]{0,63}(?:\.[a-z0-9_-]{1,64}){1,6}")

# How long reading the settings of a program may take (SEC-03).
SETTINGS_TIMEOUT_SECONDS = 20.0

# Samba's settings, where the distributions keep them.
SAMBA_CONF = "/etc/samba/smb.conf"

# BIND's settings: where Debian and Ubuntu keep them, and where RHEL and SUSE do.
BIND_CONFS = ("/etc/bind/named.conf", "/etc/named.conf")

# Tomcat's settings, a folder for each Tomcat a distribution installs, and where the apps of the
# one with that NAME are: Debian, Ubuntu and RHEL keep them in the first folder, SUSE in the second.
TOMCAT_CONFS = "/etc/tomcat*"
TOMCAT_APPS = ("/var/lib/NAME/webapps", "/srv/NAME/webapps")
# Where RHEL lets an administrator add more Tomcats, each with its settings. They are not read.
TOMCAT_OTHERS = "/var/lib/tomcats"
# The most apps of a Tomcat to read, and the largest file. Tomcat's own web.xml has 170 KB.
TOMCAT_APP_COUNT = 200
TOMCAT_FILE_BYTES = 524_288

# Where nginx's settings are read: where Debian, Ubuntu, RHEL, SUSE, Alpine and nginx.org keep
# them, the modules RHEL's nginx.conf includes, and what certbot adds to a server. An include of
# another place is not followed, and what depends on it is unknown.
NGINX_CONF = "/etc/nginx/nginx.conf"
NGINX_PLACES = (
    "/etc/nginx",
    "/usr/share/nginx/modules",
    "/etc/letsencrypt/options-ssl-nginx.conf",
)
# Files beside the settings that may hold secrets, further to SECRET_PATHS, and nginx's modules,
# which are programs.
NGINX_UNREAD = ("*.crt", "*.p12", "*.pfx", "*.jks", "*htpasswd*", "*.key.*", "*.pem.*", "*.so")
# The most files read of nginx's settings, how many folders down, and the most bytes of each
# (SEC-06).
NGINX_FILES = 500
NGINX_DEPTH = 6
NGINX_FILE_BYTES = 262_144

# Package databases whose change time tells that packages changed (CHK-06). rpm keeps its database
# in one of these, depending on the release; /usr/lib/sysimage is newer.
PACKAGE_DATABASES = (
    "/var/lib/dpkg/status",
    "/var/lib/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/usr/lib/sysimage/rpm/Packages",
    "/lib/apk/db/installed",
)


def os_release() -> ReadCommand:
    """Read the distribution, its release and the running kernel.

    The kernel is on the first line and os-release follows, from /usr/lib where /etc has none.
    The script is fixed: no value is put into it.
    """
    script = "uname -r && { cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release; }"
    return ReadCommand(("sh", "-c", script), OS_RELEASE_TIMEOUT_SECONDS)


def list_dpkg_packages() -> ReadCommand:
    """List installed deb packages with their version and source package.

    One line a package: status, name, version, source and source version, separated by tabs.
    Messages are in English, so one the scan account may not read the database can be told.
    """
    fields = "${Status}\t${Package}\t${Version}\t${source:Package}\t${source:Version}"
    return ReadCommand(
        ("env", "LC_ALL=C", "dpkg-query", "--show", f"--showformat={fields}\\n"),
        PACKAGES_TIMEOUT_SECONDS,
    )


def list_apt_origins() -> ReadCommand:
    """Read which repository, by the Origin of its Release file, each installed deb came from.

    First `apt-cache policy` without packages: each repository with its release line, which holds
    o=<origin>. Then, after a line #installed, `apt-cache policy` for every package dpkg knows: the
    version table, where *** marks the installed version and the repositories under it give it.
    The package names are passed on within the server, so nothing but the fixed script is sent.
    """
    script = (
        "LC_ALL=C apt-cache policy && echo '#installed' && "
        "dpkg-query --show --showformat='${binary:Package}\\n' | LC_ALL=C xargs -r apt-cache policy"
    )
    return ReadCommand(("sh", "-c", script), PACKAGES_TIMEOUT_SECONDS)


def list_rpm_packages() -> ReadCommand:
    """List installed rpm packages with their epoch, version, release, source package and vendor.

    One line a package: name, epoch, version, release, architecture, source rpm and vendor,
    separated by tabs. Messages are in English.
    """
    fields = "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{VENDOR}"
    return ReadCommand(
        ("env", "LC_ALL=C", "rpm", "--query", "--all", f"--queryformat={fields}\\n"),
        PACKAGES_TIMEOUT_SECONDS,
    )


def list_apk_packages() -> ReadCommand:
    """List installed apk packages with their version and origin.

    Reads the lines of the apk database that name a package (P:), its version (V:) and its origin
    (o:), without starting apk. Messages are in English.
    """
    return ReadCommand(
        ("env", "LC_ALL=C", "grep", "-E", "^[PVo]:", "/lib/apk/db/installed"),
        PACKAGES_TIMEOUT_SECONDS,
    )


# Defines owned, which asks the package manager whether a package put a file there. dpkg-query takes a
# name for a pattern, so what would be special in one is escaped, and packages from before Debian
# moved /lib still name their files there.
_OWNED = r"""owned() {
  if command -v dpkg-query >/dev/null 2>&1; then
    set -- "$(printf '%s' "$1" | sed 's/[][*?\\]/\\&/g')"
    dpkg-query --search "$1" >/dev/null 2>&1 && return
    case "$1" in /usr/lib*) dpkg-query --search "${1#/usr}" >/dev/null 2>&1 ;; *) false ;; esac
  elif command -v rpm >/dev/null 2>&1; then rpm --query --file "$1" >/dev/null 2>&1
  elif command -v apk >/dev/null 2>&1; then apk info --who-owns "$1" >/dev/null 2>&1
  else return 1; fi
}"""


def list_unmanaged_software() -> ReadCommand:
    """List the names of software no package manager installed, without reading any file.

    One line each, a kind and a name separated by a tab:
    - unmanaged: an entry of /opt, /usr/local/bin or /usr/local/sbin that no package owns.
    - snap, flatpak: the file name of an installed snap, the name of an installed flatpak.
    Names come only from these fixed places, and the script is fixed: no value is put into it.
    Control characters are taken out of the names, so a name cannot pose as another line (SEC-06).
    """
    script = r"""
show() { printf '%s\t%s\n' "$1" "$(printf '%s' "$2" | tr -d '\000-\037\177')"; }
OWNED
for path in /opt/* /usr/local/bin/* /usr/local/sbin/*; do
  { [ -e "$path" ] || [ -L "$path" ]; } || continue
  owned "$path" || show unmanaged "$path"
done
for path in /var/lib/snapd/snaps/*.snap; do
  if [ -e "$path" ]; then show snap "${path##*/}"; fi
done
for path in /var/lib/flatpak/app/*; do
  if [ -e "$path" ]; then show flatpak "${path##*/}"; fi
done
true
""".replace("OWNED", _OWNED)
    return ReadCommand(("sh", "-c", script), UNMANAGED_TIMEOUT_SECONDS)


def list_containers() -> ReadCommand:
    """List the container runtimes and the mounted roots of running containers, as the scan account
    sees them (CHK-07, #200).

    One line each: `runtime` and a directory or socket that exists, or `mount` and the mount point
    of an overlay file system, separated by a tab. /proc/mounts writes a line break in a mount point
    as an escape, so none can pose as another line (SEC-06). No container is entered.
    """
    script = r"""
for path in /var/lib/docker /var/lib/containers /run/containerd/containerd.sock; do
  if [ -e "$path" ]; then printf 'runtime\t%s\n' "$path"; fi
done
awk '$3 == "overlay" || $3 == "fuse.fuse-overlayfs" { print "mount\t" $2 }' /proc/mounts
"""
    return ReadCommand(("sh", "-c", script), STATUS_TIMEOUT_SECONDS)


def find_python_packages(roots: Iterable[str]) -> ReadCommand:
    """Find the installed Python packages below the roots, by the names of their metadata folders.

    Prints the path of each *.dist-info and *.egg-info. Below /usr/lib/python3* and
    /usr/lib64/python3*, where distributions install, it adds a tab and the first line of the
    folder's INSTALLER file, which pip and uv fill in. No other file is read, and python and pip
    never start (VUL-03). See _library_search for the rest of the output.
    """
    return _library_search(roots, _PYTHON_PLACE)


def find_npm_packages(roots: Iterable[str]) -> ReadCommand:
    """Read the package.json of each package installed in a node_modules below the roots.

    Only a package's own package.json is read, as node_modules/<name>/package.json or
    node_modules/@<scope>/<name>/package.json, at most 1 MiB of it. Each is printed between two
    record separators (octal 036): the path on the first line, then the contents. node and npm never
    start (VUL-03). See _library_search for the rest of the output.
    """
    return _library_search(roots, _NPM_PLACE)


def find_ruby_packages(roots: Iterable[str]) -> ReadCommand:
    """Find the installed Ruby gems below the roots, by the names of their specification files.

    Prints the path of each *.gemspec in a directory named specifications, as RubyGems and Bundler
    keep <home>/specifications/<name>-<version>[-<platform>].gemspec and
    <home>/specifications/default/... for a Ruby's own gems. Below /usr/lib/ruby, where Debian,
    Ubuntu and Alpine keep their Ruby's gems, it adds a tab and `cache` if <home>/cache holds the
    gem's .gem file, which `gem install` keeps and the distributions' packages do not. No file is
    read, and ruby, gem and bundle never start (VUL-03). See _library_search for the rest of the
    output.
    """
    return _library_search(roots, _RUBY_PLACE)


def find_php_packages(roots: Iterable[str]) -> ReadCommand:
    """Read the vendor/composer/installed.json of each Composer project below the roots.

    Composer lists there every package it installed in the project's vendor directory. At most
    1 MiB of each is read, and printed as find_npm_packages prints a package.json. php and composer
    never start (VUL-03). See _library_search for the rest of the output.
    """
    return _library_search(roots, _PHP_PLACE)


def find_dotnet_packages(roots: Iterable[str]) -> ReadCommand:
    """Read each *.deps.json below the roots, which lists the packages a .NET application or
    runtime was built with.

    At most 1 MiB of each is read, and printed as find_npm_packages prints a package.json. dotnet
    never starts (VUL-03). See _library_search for the rest of the output.
    """
    return _library_search(roots, _DOTNET_PLACE)


def find_programs(roots: Iterable[str]) -> ReadCommand:
    """Read what Go and Rust programs below the roots say they were built from.

    Of each executable file over 64 KiB that is an ELF file, the table of its sections is read, and
    then only these sections, at most 1 MiB of each: .go.buildinfo, which Go fills in, .dep-v0, which
    cargo auditable adds, and .comment, where rustc names itself. A file a package owns is left out.
    Each program is printed as find_npm_packages prints a package.json, with these lines:
    - go<tab><Go version>, then path, mod, dep and => lines as `go version -m` gives them, cut to the
      name and the version. The build settings, which can hold secrets, never leave the server
      (SEC-04).
    - go-unlisted: a Go program from before Go 1.18, which keeps its modules elsewhere.
    - rust<tab><.dep-v0 in hexadecimal>: a compressed list of crates.
    - rust-unlisted: a Rust program without that list.
    - packed: an ELF file without a table of sections, as packers such as UPX leave.
    - unreadable: a file the account may run but not read.
    The .crates2.json of `cargo install` is printed as it is, at most 1 MiB. No program found is
    started, nor go, cargo or rustc (VUL-03). See _library_search for the rest of the output.
    """
    return _library_search(roots, _PROGRAM_PLACE)


def find_java_packages(roots: Iterable[str]) -> ReadCommand:
    """List the libraries in each *.jar, *.war and *.ear below the roots, without unpacking them.

    Each archive, a regular file or a link to one, is opened once, and unzip reads that open file
    as /dev/fd/3: replacing the path meanwhile, for one with a named pipe that would make unzip
    wait until the time limit, changes nothing, and unzip never reads the path as a pattern.
    `unzip -l` lists the names in the archive, which the zip keeps at its end; busybox's unzip
    lists them the same way. Of the names, only jars inside the archive and
    META-INF/maven/<group>/<artifact>/pom.properties files are kept. Each pom.properties is read
    with `unzip -p` to stdout, at most JAVA_PROPERTIES_BYTES of it, and only its groupId,
    artifactId and version leave the server. Nothing is written: no file is unpacked, and no
    temporary file is made. java, mvn and jar never start (VUL-03, decided 2026-12-22). Archives
    below JAVA_DISTRIBUTION_PLACES are not read.

    Each jar inside an archive is read once with `unzip -p` to grep, which keeps only the names of
    the pom.properties files in it. A zip holds the names of its files as they are, so they show
    without unpacking the jar a second time, and they tell the jar's group. What the files hold is
    packed and is not read. A jar whose name unzip could read as a pattern or an option is not
    read for its group.

    One line each, the archive's path first, then a tab and:
    - `jar<tab><name>`: a jar inside the archive, such as BOOT-INF/lib/log4j-core-2.14.1.jar.
    - `pom<tab><groupId><tab><artifactId><tab><version>`: a pom.properties inside the archive.
    - `own<tab><name><tab><groupId><tab><artifactId>`: a pom.properties inside the jar of that name
      in the archive, if the jar's file name starts with the artifactId. At most JAVA_JAR_GROUPS of
      them for each jar, and they do not count toward JAVA_ARCHIVE_ENTRIES.
    - `listed`: the archive was listed to its end. Each archive gets one of `listed`, `cut`,
      `unreadable` and `nounzip`, so archives without libraries in them are seen too.
    - `cut`: the archive held more than JAVA_ARCHIVE_ENTRIES jars and pom.properties files, and the
      rest are left out.
    - `unreadable`: the archive could not be opened or listed, or one of its pom.properties
      could not be read, or held its keys past JAVA_PROPERTIES_BYTES.
    - `nounzip`: the server has no unzip that runs, so the archive was not read.

    Names in an archive come from whoever built it. Only names made of printable ASCII, no longer
    than JAVA_ENTRY_NAME, are printed; others are counted as #skipped. Only pom.properties whose
    group and artifact are made of letters, digits, dots, hyphens and underscores are read, so a
    name never reaches unzip as an option or a wildcard. Values that are not made of such
    characters, plus and tilde, are dropped. Skipped names count toward JAVA_ARCHIVE_ENTRIES too.
    See _library_search for the rest of the output.
    """
    return _library_search(roots, _JAVA_PLACE)


def find_known_programs(roots: Iterable[str]) -> ReadCommand:
    """Find well-known programs below the roots, with the version each states in its own file (#199).

    Looks for executables named as nginx, Apache httpd, Node.js, PHP, PostgreSQL, MariaDB and OpenSSL
    name theirs, and for Tomcat's RELEASE-NOTES. Each is printed as its path, a tab, the program's
    name, a tab, and the first text in the file of the form that program states its version in, such
    as nginx/1.24.0. The text is empty if there is none, and `unreadable` if the account may not read
    the file. Nothing else of a file leaves the server. A file a package owns is left out, and no
    program found is started (SEC-01). See _library_search for the rest of the output.
    """
    return _library_search(roots, _KNOWN_PLACE)


def _library_search(roots: Iterable[str], place: str) -> ReadCommand:
    """Run `place` in each root and each local file system mounted below it, at low priority.

    A root that is a link is searched as the folder it leads to, under that folder's own path: find
    does not enter a link it is given, and mounts and the distribution's places are told by their
    paths (#238). A root the scan account cannot reach is printed as find's error, and a missing one
    is not searched.

    Network drives are not searched: each is printed as #network<tab><mount point>. After each
    root, #searched<tab><root> is printed, so roots the time limit cut off can be told. Errors of
    find, such as directories it may not read, are printed as find prints them. The roots come from
    the server registration and reach the script as arguments, never as code (CHK-06).

    Anyone with an account on the server can name files, and a line break or a record separator in a
    name would pose as other lines of the output. So a directory with a control character in its
    name is not entered, nor a file named so read or listed: #skipped is printed for each, without
    the name (SEC-06). Mount points with such names, which /proc/mounts escapes, are skipped too, and
    so is a folder that a root leads to if its path has one, or a backslash, which awk would read as
    an escape.
    """
    roots = tuple(roots)
    if not all(root.startswith("/") for root in roots):
        # find would take a root such as -delete for an action.
        raise ValueError("Library roots must be absolute paths")
    script = _SEARCH.replace("NETWORK_FILESYSTEMS", _NETWORK_FILESYSTEMS).replace("PLACE", place)
    arguments = ("nice", "-n", "19", "timeout", str(LIBRARY_SEARCH_SECONDS), "sh", "-c", script)
    return ReadCommand(
        (*arguments, "sh", *roots),
        LIBRARY_SEARCH_SECONDS + 10,
        most_output=LIBRARY_SEARCH_OUTPUT,
    )


# File systems of network drives, which library searches leave out (VUL-03).
_NETWORK_FILESYSTEMS = "^(nfs|nfs4|cifs|smb3|smbfs|fuse[.]sshfs|fuse[.]s3fs|9p|ceph|glusterfs|afs)$"

# The file systems a search as root leaves out: network drives, by the names above, and the kernel's.
_NOT_SEARCHED_AS_ROOT = (
    *("nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "fuse.s3fs", "9p", "ceph"),
    *("glusterfs", "afs", "proc", "sysfs"),
)

_SEARCH = r"""
command -v ionice >/dev/null 2>&1 && ionice -c 3 -p $$ >/dev/null 2>&1
for asked in "$@"; do
  case "$asked" in /*) ;; *) continue ;; esac
  LC_ALL=C find "$asked/" -maxdepth 0 2>&1 >/dev/null
  root=
  if [ -d "$asked" ]; then
    root=$(readlink -f "$asked" && echo .)
    root=${root%??}
    case "$root" in
      /*[[:cntrl:]]*|/*\\*) echo '#skipped'; root= ;;
      /*) ;;
      *) printf 'find: %s: its folder could not be told\n' "$asked"; root= ;;
    esac
  fi
  if [ -n "$root" ]; then
    places=$(awk -v root="$root" -v netfs='NETWORK_FILESYSTEMS' '
      function under(path, dir) { return dir == "/" || path == dir || index(path, dir "/") == 1 }
      { mount = $2; gsub(/\\040/, " ", mount) }
      under(root, mount) && length(mount) >= length(best) { best = mount; fs = $3 }
      mount != root && under(mount, root) {
        print (index(mount, "\\") ? "#skipped" : ($3 ~ netfs ? "#network\t" : "") mount)
      }
      END { print (fs ~ netfs ? "#network\t" : "") root }
    ' /proc/mounts 2>/dev/null) || places=$root
    [ -n "$places" ] || places=$root
    printf '%s\n' "$places" | while IFS= read -r place; do
      case "$place" in
        '#'*) printf '%s\n' "$place" ;;
        *) PLACE ;;
      esac
    done
  fi
  printf '#searched\t%s\n' "$asked"
done
"""


def _skipping(*names: str, also: str = "") -> str:
    """The start of each find expression, which leaves out names with a control character.

    It prints #skipped for what could hide a library: a directory, or a file with a name the search
    looks for, or that the find expression `also` is true for. Other files with such names hide
    nothing.
    """
    looked_for = (f"-name '{name}'" for name in names)
    hiding = " -o ".join(("-type d", *looked_for, *([also] if also else [])))
    return rf"-name '*[[:cntrl:]]*' \( {hiding} \) -prune -exec echo '#skipped' \; -o"


_PYTHON_PLACE = r"""LC_ALL=C find "$place" -xdev SKIP \
            \( -name '*.dist-info' -o -name '*.egg-info' \) -print -prune 2>&1 |
          while IFS= read -r line; do
            case "$line" in
              /usr/lib/python3*/*|/usr/lib64/python3*/*)
                printf '%s\t%s\n' "$line" \
                  "$(head -c 64 "$line/INSTALLER" 2>/dev/null | tr -cd 'A-Za-z0-9\n' | head -n 1)" ;;
              *) printf '%s\n' "$line" ;;
            esac
          done""".replace("SKIP", _skipping("*.dist-info", "*.egg-info"))

# Prints the file $file between two record separators: its path, then at most 1 MiB of it, with no
# record separator in it. Reading a named pipe would wait for a writer until the time limit, so of
# anything but a file, or a link to one, only the path is printed.
_PRINT_FILE = r"""printf '\036%s\n' "$file"
            if [ -f "$file" ]; then head -c 1048576 "$file" 2>/dev/null | tr -d '\036'; fi
            printf '\n\036\n'"""

_NPM_PLACE = r"""LC_ALL=C find "$place" -xdev SKIP \
            -name package.json -path '*/node_modules/*' -print 2>&1 |
          while IFS= read -r file; do
            case "$file" in /*) ;; *) printf '%s\n' "$file"; continue ;; esac
            dir=${file%/package.json}; parent=${dir%/*}
            case "$parent" in
              */node_modules) ;;
              */node_modules/@*) case "${parent%/*}" in */node_modules) ;; *) continue ;; esac ;;
              *) continue ;;
            esac
            PRINT_FILE
          done""".replace("SKIP", _skipping()).replace("PRINT_FILE", _PRINT_FILE)

_RUBY_PLACE = r"""LC_ALL=C find "$place" -xdev SKIP \
            -name '*.gemspec' -path '*/specifications/*' -print 2>&1 |
          while IFS= read -r line; do
            case "$line" in
              /usr/lib/ruby/*/specifications/*)
                spec=${line##*/}; home=${line%/specifications/*}
                if [ -e "$home/cache/${spec%.gemspec}.gem" ]; then
                  printf '%s\tcache\n' "$line"
                else
                  printf '%s\t\n' "$line"
                fi ;;
              *) printf '%s\n' "$line" ;;
            esac
          done""".replace("SKIP", _skipping("*.gemspec"))

_PHP_PLACE = r"""LC_ALL=C find "$place" -xdev SKIP \
            -name installed.json -path '*/vendor/composer/installed.json' -print 2>&1 |
          while IFS= read -r file; do
            case "$file" in /*) ;; *) printf '%s\n' "$file"; continue ;; esac
            PRINT_FILE
          done""".replace("SKIP", _skipping()).replace("PRINT_FILE", _PRINT_FILE)

_DOTNET_PLACE = r"""LC_ALL=C find "$place" -xdev SKIP -name '*.deps.json' -print 2>&1 |
          while IFS= read -r file; do
            case "$file" in /*) ;; *) printf '%s\n' "$file"; continue ;; esac
            PRINT_FILE
          done""".replace("SKIP", _skipping("*.deps.json")).replace("PRINT_FILE", _PRINT_FILE)

# Files that may be a program: anyone may run them, and they are larger than 64 KiB, as every Go and
# Rust program is.
_EXECUTABLE = r"-type f -size +128 \( -perm -100 -o -perm -010 -o -perm -001 \)"

# `packaged` is true if a package owns $file, which a library search found. dpkg knows a file only by
# the path in its package, and a root such as /opt may be a link that the search has followed, so the
# path through the root as it was asked for is tried too.
_PACKAGED = (
    _OWNED
    + r"""
packaged() {
  owned "$file" && return
  [ "$asked" != "$root" ] && owned "${asked%/}${file#"$root"}"
}"""
)

# Reads the ELF file $file by od, which goes straight to an offset. `program` prints what
# find_programs tells of it, or nothing. In it:
# - numbers is awk code that reads od's bytes, and numbers of the file's byte order from them.
# - sections prints the name, offset and size of the sections looked for, or "packed" without a table.
# - go_program reads the .go.buildinfo at offset $1 of size $2: a mark, two bytes of flags, and from
#   the 33rd byte the version and the modules, each after its length.
_PROGRAM = r"""
export LC_ALL=C
tab=$(printf '\t'); arrow=$(printf '=\076')
numbers='function num(at, size,  n, i) {
    n = 0
    for (i = 0; i < size; i++) n = n * 256 + b[at + (big ? i : size - 1 - i)]
    return n
  }
  { for (i = 1; i <= NF; i++) b[total++] = $i }'
OWNED
bytes() { od -A n -v -t u1 -j "$1" -N "$2" "$file" 2>/dev/null; }
slice() { tail -c "+$(($1 + 1))" "$file" 2>/dev/null | head -c "$2"; }
sections() {
  set -- $(bytes 0 64 | awk "$numbers"'
    END {
      big = (b[5] == 2); wide = (b[4] == 2)
      start = wide ? num(40, 8) : num(32, 4); at = wide ? 58 : 46
      entry = num(at, 2); count = num(at + 2, 2); names = num(at + 4, 2)
      if (start == 0 || count == 0) print "packed"
      else if (entry == (wide ? 64 : 40) && count <= 1000 && names < count)
        printf "%d %d %.0f %d %d\n", big, wide, start, count * entry, names
    }')
  if [ $# -ne 5 ]; then echo "$*"; return; fi
  table=$(bytes "$3" "$4" | awk -v big="$1" -v wide="$2" -v names="$5" "$numbers"'
    function line(at) {
      return sprintf("%.0f %.0f %.0f", num(at, 4), wide ? num(at + 24, 8) : num(at + 16, 4),
        wide ? num(at + 32, 8) : num(at + 20, 4))
    }
    END {
      entry = wide ? 64 : 40
      if (total < (names + 1) * entry) exit
      print line(names * entry)
      for (at = 0; at + entry <= total; at += entry) if (num(at + 4, 4) != 8) print line(at)
    }')
  [ -n "$table" ] || return
  set -- $table
  if [ "$3" -gt 65536 ]; then set -- "$1" "$2" 65536; fi
  { printf '%s\nnames\n' "$table"; bytes "$2" "$3"; } | awk '
    $1 == "names" { reading = 1; next }
    !reading { if (NR != 1) { name[++count] = $1; place[count] = $2 " " $3 }; next }
    { for (i = 1; i <= NF; i++) text = text ($i < 33 || 126 < $i ? " " : sprintf("%c", $i + 0)) }
    END {
      for (i = 1; i <= count; i++) {
        found = substr(text, name[i] + 1, 14); sub(/ .*/, "", found)
        if (found == ".go.buildinfo" || found == ".dep-v0" || found == ".comment")
          print found, place[i]
      }
    }'
}
go_program() {
  set -- "$1" "$2" $(bytes "$1" 48)
  [ "$3 $4 $5 $6 $7 $8" = "255 32 71 111 32 98" ] || return
  if [ $((${18:-0} & 2)) -eq 0 ] || [ "${35:-128}" -ge 128 ]; then echo go-unlisted; return; fi
  printf 'go\t%s\n' "$(slice $(($1 + 33)) "${35}" | tr -cd ' -~')"
  size=$(($2 - 33 - ${35})); if [ "$size" -gt 1048576 ]; then size=1048576; fi
  slice $(($1 + 33 + ${35})) "$size" | tr '\000-\010\013-\037\177-\377' '\n' |
    grep -E "^(path|mod|dep|$arrow)$tab" | cut -f 1-3
}
program() {
  [ -f "$file" ] || return
  if ! [ -r "$file" ]; then packaged || framed unreadable; return; fi
  case $(bytes 0 4) in *127*69*76*70*) ;; *) return ;; esac
  found=$(sections); modules=; crates=; comment=; told=
  [ -n "$found" ] || return
  while read -r name offset size; do
    case "$name" in
      packed) told=packed ;;
      .go.buildinfo) modules="$offset $size" ;;
      .dep-v0) crates="$offset $size" ;;
      .comment) comment="$offset $size" ;;
    esac
  done <<END
$found
END
  if [ -n "$modules" ]; then told=$(go_program $modules); fi
  if [ -n "$crates" ]; then
    set -- $crates; if [ "$2" -gt 1048576 ]; then set -- "$1" 1048576; fi
    told="$told
rust$tab$(od -A n -v -t x1 -j "$1" -N "$2" "$file" 2>/dev/null | tr -d ' \n')"
  elif [ -z "$told" ] && [ -n "$comment" ]; then
    set -- $comment
    if slice "$1" 4096 | head -c "$2" | tr '\000' '\n' | grep -q '^rustc version '; then
      told=rust-unlisted
    fi
  fi
  [ -n "$told" ] || return
  packaged || framed "$told"
}
framed() { printf '\036%s\n%s\n\036\n' "$file" "$1"; }
""".replace("OWNED", _PACKAGED)

_KNOWN_PROGRAMS = ("nginx", "httpd", "node", "php", "php-fpm", "postgres", "mariadbd", "mysqld")
_KNOWN_NAMES = " -o ".join(f"-name {name}" for name in (*_KNOWN_PROGRAMS, "openssl"))

# What may follow a version's first number, to tell a release from what comes before one. Node.js
# keeps its version beside other text with nothing between, so of it only the words of its own
# builds are taken.
# `version` prints the first text in $file that the pattern $1 matches. A mysqld is MariaDB's older
# name for its server or Oracle's, whose file states no such text.
_KNOWN_PLACE = (
    r"""
OWNED
          version() {
            tr -c ' -~' '\n' < "$file" 2>/dev/null | grep -o -E "$1" | head -n 1
          }
          LC_ALL=C find "$place" -xdev SKIP -type f \( -name RELEASE-NOTES -o \
            \( EXECUTABLE \( NAMES \) \) \) -print 2>&1 |
          while IFS= read -r file; do
            case "$file" in
              */RELEASE-NOTES) name=tomcat; pattern='Apache Tomcat Version [0-9]REST' ;;
              */nginx) name=nginx; pattern='nginx/[0-9]REST' ;;
              */httpd) name=httpd; pattern='Apache/[0-9]REST' ;;
              */node) name=node; pattern='node\.js/v[0-9.]+(-(rc|nightly|test|pre|v8-canary)[-.0-9a-z]*)?' ;;
              */php|*/php-fpm) name=php; pattern='X-Powered-By: PHP/[0-9]REST' ;;
              */postgres) name=postgres; pattern='postgres \(PostgreSQL\) [0-9]REST' ;;
              */mariadbd|*/mysqld) name=mariadb; pattern='[0-9]+\.[0-9]+\.[0-9]+-MariaDBREST' ;;
              */openssl) name=openssl; pattern='OpenSSL [0-9]REST' ;;
              *) printf '%s\n' "$file"; continue ;;
            esac
            if [ -r "$file" ]; then
              case "$name $(od -A n -t x1 -N 4 "$file" 2>/dev/null | tr -d ' ')" in
                tomcat*) told=$(version "$pattern"); [ -n "$told" ] || continue ;;
                *' 7f454c46') told=$(version "$pattern") ;;
                *) continue ;;
              esac
            else
              told=unreadable
            fi
            packaged </dev/null || printf '%s\t%s\t%s\n' "$file" "$name" "$told"
          done""".replace("OWNED", _PACKAGED)
    .replace("SKIP", _skipping(also=_EXECUTABLE))
    .replace("EXECUTABLE", _EXECUTABLE)
    .replace("NAMES", _KNOWN_NAMES)
    .replace("REST", "[-+~.0-9A-Za-z]*")
)

_PROGRAM_PLACE = (
    _PROGRAM
    + r"""
          find "$place" -xdev SKIP \( -name .crates2.json -o EXECUTABLE \) -print 2>&1 |
          while IFS= read -r file; do
            case "$file" in
              */.crates2.json)
            PRINT_FILE ;;
              /*) program </dev/null ;;
              *) printf '%s\n' "$file" ;;
            esac
          done""".replace("SKIP", _skipping(also=_EXECUTABLE))
    .replace("EXECUTABLE", _EXECUTABLE)
    .replace("PRINT_FILE", _PRINT_FILE)
)

# Reads what `unzip -l` lists of an archive, then `#exit <code>`. Info-ZIP's and busybox's unzip
# both print a size, a date and a time before each name, between two lines of dashes; busybox
# before 1.25 starts the first line of dashes with a space. Names come from whoever built the
# archive. Info-ZIP shows a control character in a name as ^ and a letter, and the unzip of Fedora
# and of busybox shows it, or a letter outside ASCII, as ?. So a jar name with ^ or ? is skipped
# too: it may not be the jar's real name. Skipped names count toward the limit as well, so this
# list has no more lines than it. 126 and 127 are the shell's: unzip could not run.
_JAVA_LIST = r"""
            /^#exit [0-9]+$/ { code = $2 + 0; next }
            listing == 0 && /^ ?-+ +-+ +-+ +-+$/ { listing = 1; next }
            listing == 1 && /^ *-+ +-+$/ { listing = 2; next }
            listing == 1 && sub(/^ *[0-9]+ +[0-9][0-9-]* [0-9][0-9:]*   /, "") {
              if ($0 ~ /^META-INF\/maven\/[^\/]+\/[^\/]+\/pom\.properties$/) kind = "pom "
              else if ($0 ~ /\.jar$/) kind = "jar\t"
              else next
              if (ENTRIES <= shown) { cut = 1; next }
              shown++
              if (kind == "pom ") {
                if ($0 !~ /^META-INF\/maven\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\/pom\.properties$/) {
                  print "#skipped"; next
                }
              } else if ($0 !~ /^[ -~]+$/ || /[?^]/ || NAME < length($0)) {
                print "#skipped"; next
              }
              print kind $0
            }
            END {
              if (code == 126 || code == 127) print "nounzip"
              else if (listing != 2) print "unreadable"
              else if (cut) print "cut"
              else print "listed"
            }""".replace("NAME", str(JAVA_ENTRY_NAME)).replace("ENTRIES", str(JAVA_ARCHIVE_ENTRIES))

# Keeps the pom.properties names that may be the jar's own: the artifactId starts the jar's file
# name. Each name is in the zip twice, before the file and in the list at the end. The names may be
# of any length, for grep reads plain bytes, so long ones are dropped here.
_JAVA_OWN = r"""
                              length($3) <= 200 && index(file, $4 "-") == 1 && !($0 in seen) {
                                seen[$0]; print $3 "\t" $4; if (++n == GROUPS) exit
                              }""".replace("GROUPS", str(JAVA_JAR_GROUPS))

# Takes groupId, artifactId and version from what `unzip -p` printed of a pom.properties, then
# `#exit <code>`. The last value of a key counts, as java.util.Properties reads them. Nothing else
# of the file is printed (CHK-06). A file cut at JAVA_PROPERTIES_BYTES loses its `#exit` line, so
# one whose keys were past the cut is unreadable, not passed over (CHK-04).
_JAVA_PROPERTIES = r"""
            BEGIN { code = -1 }
            /^#exit [0-9]+$/ { code = $2 + 0; next }
            { sub(/\r$/, "") }
            /^[ \t]*(groupId|artifactId|version)[ \t]*[=:]/ {
              key = $0; sub(/^[ \t]*/, "", key); sub(/[ \t]*[=:].*$/, "", key)
              value = $0; sub(/^[^=:]*[=:][ \t]*/, "", value); sub(/[ \t]*$/, "", value)
              if (value ~ /^[A-Za-z0-9._+~-]+$/ && length(value) <= 200) found[key] = value
              else delete found[key]
            }
            END {
              if (("groupId" in found) && ("artifactId" in found) && ("version" in found))
                print "pom\t" found["groupId"] "\t" found["artifactId"] "\t" found["version"]
              else if (code != 0) print "unreadable"
            }"""

_JAVA_PLACE = r"""unzip=; if command -v unzip >/dev/null 2>&1; then unzip=yes; fi
          LC_ALL=C find "$place" -xdev SKIP \
            \( -name '*.jar' -o -name '*.war' -o -name '*.ear' \) -print 2>&1 |
          while IFS= read -r file; do
            case "$file" in /*) ;; *) printf '%s\n' "$file"; continue ;; esac
            case "$file" in DISTRIBUTION) continue ;; esac
            [ -f "$file" ] || continue
            if [ -z "$unzip" ]; then printf '%s\tnounzip\n' "$file"; continue; fi
            opened=
            {
              opened=yes
              if [ -f /dev/fd/3 ]; then
                { unzip -l /dev/fd/3 </dev/null 2>/dev/null; printf '\n#exit %s\n' "$?"; } |
                  LC_ALL=C awk 'LIST' |
                  while IFS= read -r line; do
                    case "$line" in
                      '#skipped') printf '%s\n' "$line" ;;
                      'pom '*)
                        out=$({ unzip -p /dev/fd/3 "${line#pom }" </dev/null 2>/dev/null
                                printf '\n#exit %s\n' "$?"; } |
                              head -c BYTES | LC_ALL=C awk 'PROPERTIES')
                        if [ -n "$out" ]; then printf '%s\t%s\n' "$file" "$out"; fi ;;
                      'jar'*)
                        printf '%s\t%s\n' "$file" "$line"
                        inner=${line#jar?}
                        case "$inner" in -*|*[][*?\\]*) continue ;; esac
                        unzip -p /dev/fd/3 "$inner" </dev/null 2>/dev/null |
                          {
                            ulimit -v MEMORY
                            LC_ALL=C grep -a -o -E 'POM_NAME' |
                              LC_ALL=C awk -F/ -v file="${inner##*/}" 'OWN'
                          } 2>/dev/null |
                          while IFS= read -r own; do
                            printf '%s\town\t%s\t%s\n' "$file" "$inner" "$own"
                          done ;;
                      *) printf '%s\t%s\n' "$file" "$line" ;;
                    esac
                  done
              else
                printf '%s\tunreadable\n' "$file"
              fi
            } 2>/dev/null 3<"$file"
            if [ -z "$opened" ]; then printf '%s\tunreadable\n' "$file"; fi
          done""".replace("SKIP", _skipping("*.jar", "*.war", "*.ear"))
_JAVA_PLACE = (
    _JAVA_PLACE.replace("DISTRIBUTION", "|".join(f"{place}*" for place in JAVA_DISTRIBUTION_PLACES))
    .replace("BYTES", str(JAVA_PROPERTIES_BYTES))
    .replace("MEMORY", str(JAVA_GREP_MEMORY))
    .replace("POM_NAME", r"META-INF/maven/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/pom\.properties")
    .replace("OWN", _JAVA_OWN)
    .replace("LIST", _JAVA_LIST)
    .replace("PROPERTIES", _JAVA_PROPERTIES)
)


def server_state() -> ReadCommand:
    """Read the server's clock, its boot and when its packages last changed (CHK-06).

    One line each, a name and a value separated by a tab: `now` and the time in seconds since the
    epoch, `boot` and the boot ID the kernel makes anew at every boot, and `packages` and the change
    time of each package database that exists, in seconds since the epoch. The script is fixed: no
    value is put into it.
    """
    databases = " ".join(PACKAGE_DATABASES)
    script = (
        "printf 'now\\t%s\\n' \"$(date +%s)\" && "
        "printf 'boot\\t%s\\n' \"$(cat /proc/sys/kernel/random/boot_id)\" && "
        f"for path in {databases}; do "
        'if [ -e "$path" ]; then printf \'packages\\t%s\\n\' "$(stat -L -c %Y "$path")"; fi; '
        "done"
    )
    return ReadCommand(("sh", "-c", script), SERVER_STATE_TIMEOUT_SECONDS)


def login_sessions() -> ReadCommand:
    """Read when each login session began and ended, without who logged in or from where (CHK-06).

    Reads the login records with wtmpdb where it is installed, else with last. One line a session:
    when it began, a tab, and when it ended, as ISO 8601 times with their offset. `open` stands for
    the end of a session still open, and `-` for one whose end was not recorded, such as a session
    cut by a crash. Boots and shutdowns are left out. Only the times leave the server: the script
    drops every other column. It fails if neither program can read the records.
    """
    script = r"""
if command -v wtmpdb >/dev/null 2>&1; then
  records=$(LC_ALL=C wtmpdb last --time-format iso) || exit 1
elif command -v last >/dev/null 2>&1; then
  records=$(LC_ALL=C last --time-format iso) || exit 1
else
  echo 'no program reads the login records' >&2
  exit 1
fi
printf '%s\n' "$records" | awk '
  $1 == "reboot" || $1 == "shutdown" || $1 == "runlevel" || $2 == "begins" { next }
  {
    start = ""; end = ""
    for (i = 1; i <= NF; i++) {
      if ($i ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/) {
        if (start == "") start = $i
        else if (end == "") end = $i
      }
    }
    if (start == "") next
    if (index($0, "still logged in")) end = "open"
    if (end == "") end = "-"
    printf "%s\t%s\n", start, end
  }'
"""
    return ReadCommand(("sh", "-c", script), LOGINS_TIMEOUT_SECONDS)


def _as_root(rule: tuple[str, ...]) -> tuple[str, ...]:
    """How the scan account runs `rule` as root: sudo, never asking for a password (-n).

    Messages are in English. sudo keeps LC_ALL, which holds no path, for the program it runs.
    """
    return ("env", "LC_ALL=C", "sudo", "-n", *rule)


def sudo_allows(rule: tuple[str, ...]) -> ReadCommand:
    """Ask sudo whether the scan account may run `rule` as root, without running it (SRV-05).

    `sudo -l` with a command exits 0 only if a rule allows that command with exactly those
    arguments. It never asks for a password (-n): without a rule it fails at once.
    """
    return ReadCommand(("env", "LC_ALL=C", "sudo", "-n", "-l", *rule), SERVER_STATE_TIMEOUT_SECONDS)


def sshd_settings() -> ReadCommand:
    """Read the settings sshd uses, with `sshd -T` as root (CHK-01).

    sshd reads its configuration as it would to accept a login, with every Include and every
    default, and prints one setting a line, a lowercase keyword, a space and the value. No Match
    block is applied. It runs as root because sshd reads its host keys, which it never prints.
    Only the values of catalog entries may leave the probe (CHK-06). Run it only through
    RootReader, which asks for the user's leave (SRV-05).
    """
    rule = (SSHD, "-T")
    return ReadCommand(_as_root(rule), ROOT_FILE_TIMEOUT_SECONDS, rule)


def container_packages(store: str) -> ReadCommand:
    """Read, as root, the package lists of the running containers in one of CONTAINER_STORES (#200).

    grep walks the store with fixed arguments and prints only the lines that begin with a key of a
    package or of the distribution, each after its file's path and a NUL: nothing else of any file
    leaves it, and it writes nothing. While it walks, grep opens files without following links, also
    those someone puts there meanwhile, so a container cannot lead it to a file of the server.
    Folders that hold no package list are left out, and so are the layers of images: the root of a
    running container is mounted whole. No program of a container runs, and nothing is run in one.
    Raises ValueError for another folder. Run it only through RootReader (SRV-05).
    """
    if store not in CONTAINER_STORES:
        raise ValueError("Only the known stores of containers are read")
    files = (f"--include={name}" for name in ("status", "installed", "os-release"))
    folders = (f"--exclude-dir={name}" for name in _NO_PACKAGE_LISTS)
    keys = [part for key in _PACKAGE_KEYS for part in ("-e", key)]
    rule = (GREP, "-r", "-a", "-s", "-H", "-Z", *files, *folders, *keys, store)
    return ReadCommand(
        _as_root(rule), CONTAINERS_TIMEOUT_SECONDS, rule, most_output=LIBRARY_SEARCH_OUTPUT
    )


def docker_layers() -> ReadCommand:
    """Read, as root, which mounted root is of which Docker container: files that hold one ID each.

    See container_packages for how grep reads them.
    """
    rule = (GREP, "-r", "-a", "-s", "-H", "-Z", "--include=mount-id", "-e", "^", DOCKER_MOUNTS)
    return ReadCommand(_as_root(rule), ROOT_FILE_TIMEOUT_SECONDS, rule)


def docker_containers() -> ReadCommand:
    """List, as root, the ID, name and image of the running Docker containers, separated by %.

    Their commands and environment, which can hold secrets, are not asked for (SEC-04).
    """
    rule = (DOCKER, "ps", "--no-trunc", "--format", _CONTAINER_FORMAT)
    return ReadCommand(_as_root(rule), CONTAINER_NAMES_TIMEOUT_SECONDS, rule)


def podman_containers() -> ReadCommand:
    """The same as docker_containers for the containers root runs with Podman."""
    rule = (PODMAN, "ps", "--no-trunc", "--format", _CONTAINER_FORMAT)
    return ReadCommand(_as_root(rule), CONTAINER_NAMES_TIMEOUT_SECONDS, rule)


def podman_mounts() -> ReadCommand:
    """List, as root, the ID of each Podman container with a mounted root, and where it is. Without
    a container's name, `podman mount` only lists."""
    rule = (PODMAN, "mount")
    return ReadCommand(_as_root(rule), CONTAINER_NAMES_TIMEOUT_SECONDS, rule)


# What awk keeps of sshd's records: the time of the first, then the time and key of each login.
_SSHD_LOGINS = r"""
  $0 == "#failed" { failed = 1; next }
  since == "" {
    since = $1; sub(/[^0-9].*/, "", since)
    if (since != "") printf "since\t%s\n", since
  }
  $4 == "Accepted" && $6 == "for" {
    at = $1; sub(/[^0-9].*/, "", at)
    key = "password"
    for (i = 7; i <= NF; i++) if ($i ~ /^SHA256:[A-Za-z0-9+\/]+$/) { key = $i; break }
    if (at != "") printf "%s\t%s\n", at, key
  }
  END { if (failed) exit 1 }"""


def sshd_logins() -> ReadCommand:
    """Read when sshd accepted each login, and with which key (CHK-06).

    journalctl runs as root with fixed arguments that give sshd's records since this boot and no
    other service's: a boot makes the snapshot untrusted anyway. Its output goes straight to awk,
    run as the scan account on the server, so no user name or address leaves the server. awk
    prints `since`, a tab and the time of the first record, which tells whether the records reach
    back to the snapshot: a trimmed journal begins later. Then one line a login: the time, a tab,
    and the SHA256 fingerprint of the key, or `password` for any other method. Times are seconds
    since the epoch. A line reads TIME HOST sshd[PID]: Accepted METHOD for USER from ADDRESS port
    PORT ssh2[: TYPE KEY], and only the message's own first words count: a user name cannot make
    a line that does. Run it only through RootReader, which asks for the user's leave (SRV-05).
    """
    rule = (
        JOURNALCTL,
        "-b",
        "-q",
        "--no-pager",
        "-o",
        "short-unix",
        "_COMM=sshd",
        "_COMM=sshd-session",
        "_COMM=sshd-auth",
    )
    # Joined, not formatted: awk's own escapes and braces stay as they are.
    script = (
        "{ " + shlex.join(_as_root(rule)) + " || echo '#failed'; } | awk '" + _SSHD_LOGINS + "'\n"
    )
    return ReadCommand(("sh", "-c", script), LOGINS_TIMEOUT_SECONDS, rule)


def root_file_status(path: str) -> ReadCommand:
    """Read the attributes of a file as root, as file_status does (SRV-05).

    The sudo rule names the path itself, so only a path SUDO_PATH matches can be read: any other
    raises ValueError. Run it only through RootReader, which asks for the user's leave.
    """
    if not SUDO_PATH.fullmatch(path):
        raise ValueError("A file read as root must be a path a sudo rule can name")
    rule = (STAT, "-L", "-c", FILE_STATUS_FORMAT, "--", path)
    return ReadCommand(_as_root(rule), ROOT_FILE_TIMEOUT_SECONDS, rule)


def root_library_names(root: str) -> ReadCommand:
    """Find, as root, the names that tell of a Python package or a Ruby gem below a search place
    (SRV-05, #5), each path followed by a NUL.

    find prints paths and opens no file. It follows no link, the place itself included, and leaves
    out network drives. The rule names the place, so one that SUDO_PATH does not match raises
    ValueError. Run it only through RootReader.
    """
    if not SUDO_PATH.fullmatch(root):
        raise ValueError("A place searched as root must be a path a sudo rule can name")
    kinds = " -o ".join(f"-fstype {kind}" for kind in _NOT_SEARCHED_AS_ROOT).split()
    names = [
        "-name",
        "*.dist-info",
        "-o",
        "-name",
        "*.egg-info",
        "-o",
        "-path",
        "*/specifications/*.gemspec",
    ]
    rule = (FIND, root, "(", *kinds, ")", "-prune", "-o", "(", *names, ")", "-print0")
    return ReadCommand(
        _as_root(rule), LIBRARY_SEARCH_SECONDS, rule, most_output=LIBRARY_SEARCH_OUTPUT
    )


def file_status(path: str) -> ReadCommand:
    """Read the attributes of a file, following links, in FILE_STATUS_FORMAT.

    Messages are in English, so a missing file can be told from one the account may not reach.
    The path is one argument, never code; one that is not absolute raises ValueError.
    """
    if not path.startswith("/"):
        raise ValueError("A file to read must be an absolute path")
    return ReadCommand(
        ("env", "LC_ALL=C", "stat", "-L", "-c", FILE_STATUS_FORMAT, "--", path),
        STATUS_TIMEOUT_SECONDS,
    )


def samba_settings() -> ReadCommand:
    """Read the settings Samba uses that facts are about, as testparm tells them (CHK-01).

    testparm reads smb.conf and what it includes, and prints the value in use of every setting,
    defaults too, so what it says holds whatever the version's defaults are. It needs no root and
    changes nothing. One line each, a name and a value separated by a tab:

    - `file`: `missing` or `unreadable`, or `testparm`: `missing`. Nothing else follows.
    - `include`: `client` if a file is included by who connects, which testparm cannot follow, or
      `unread` if one was passed over. testparm tells that only with `-d 2`.
    - `loaded`: `yes` if testparm took the settings. Its exit code says nothing: it is 1 for a
      mere warning too.
    - `section`: `global` or `share`, never the share's name, and then the settings of it.

    Only the settings named in the script leave the server, and the script is fixed.
    """
    script = r"""
LC_ALL=C; export LC_ALL
PATH="$PATH:/usr/sbin:/sbin"
settings=SAMBA_CONF
if [ ! -e "$settings" ]; then printf 'file\tmissing\n'; exit 0; fi
if [ ! -r "$settings" ]; then printf 'file\tunreadable\n'; exit 0; fi
if ! command -v testparm >/dev/null 2>&1; then printf 'testparm\tmissing\n'; exit 0; fi
if grep -E -i -q -s '^[[:space:]]*(include|config[[:space:]]*file)[[:space:]]*=.*%' \
    "$settings" "${settings%/*}"/*.conf; then printf 'include\tclient\n'; fi
told=$(testparm -d 2 -s "$settings" 2>&1 >/dev/null </dev/null)
case "$told" in *"include file"*) printf 'include\tunread\n' ;; esac
case "$told" in *"Loaded services file OK"*) printf 'loaded\tyes\n' ;; *) exit 0 ;; esac
testparm -s -v "$settings" 2>/dev/null </dev/null | awk '
  /^\[/ { printf "section\t%s\n", tolower($0) == "[global]" ? "global" : "share"; next }
  {
    at = index($0, "=")
    if (!at) next
    name = tolower(substr($0, 1, at - 1)); value = substr($0, at + 1)
    gsub(/^[ \t]+|[ \t]+$/, "", name); gsub(/^[ \t]+|[ \t]+$/, "", value)
    if (name == "server schannel" || name == "nt pipe support" || name == "vfs objects" ||
        name == "fruit:metadata" || name == "fruit:resource" || name == "config file")
      printf "%s\t%s\n", name, value
  }'
"""
    script = script.replace("SAMBA_CONF", SAMBA_CONF)
    return ReadCommand(("sh", "-c", script), SETTINGS_TIMEOUT_SECONDS)


def bind_settings() -> ReadCommand:
    """Read what BIND's settings say of recursion and DNSSEC validation (CHK-01).

    named-checkconf reads named.conf and what it includes, and prints them in one form, with the
    secrets of keys hidden (`-x`). It tells no defaults, needs no root and changes nothing. One
    line each, a name and a value separated by a tab:

    - `file`: `missing`, `several` if there are settings in more than one place, or `unreadable`,
      or `checkconf`: `missing`. Nothing else follows.
    - `section`: `options` or `view`, never the view's name, and then `recursion` and
      `dnssec-validation` where it sets them: `yes`, `no`, `auto`, or `other`.
    - `denied`: `yes` if the account may not read a file or enter a folder the settings name.
    - `exit`: the exit code. It is 0 only if all was read and BIND would take it, warnings aside.
      `unclear` if a quote was left open, as settings may then have been passed over.
    """
    script = r"""
LC_ALL=C; export LC_ALL
PATH="$PATH:/usr/sbin:/sbin"
settings=
for each in BIND_CONFS; do
  [ -e "$each" ] || continue
  if [ -z "$settings" ]; then settings=$each
  elif [ "$(readlink -f "$each")" != "$(readlink -f "$settings")" ]; then
    printf 'file\tseveral\n'; exit 0
  fi
done
if [ -z "$settings" ]; then printf 'file\tmissing\n'; exit 0; fi
if [ ! -r "$settings" ]; then printf 'file\tunreadable\n'; exit 0; fi
if ! command -v named-checkconf >/dev/null 2>&1; then printf 'checkconf\tmissing\n'; exit 0; fi
{ named-checkconf -px "$settings" 2>&1 </dev/null; printf '\n\036%s\n' "$?"; } | awk '
  substr($0, 1, 1) == "\036" {
    printf "exit\t%s\n", open ? "unclear" : substr($0, 2)
    next
  }
  /^\/.*: permission denied$/ && !denied { denied = 1; printf "denied\tyes\n" }
  {
    # A quoted text may go on over lines that look like settings.
    text = $0; gsub(/\\./, "", text)
    quoted = open; if (gsub(/"/, "", text) % 2) open = !open
    if (quoted) next
  }
  /^[a-z]/ {
    inside = $1 == "options" || $1 == "view"
    if (inside) printf "section\t%s\n", $1
    next
  }
  inside && /^\t[a-z]/ && NF == 2 && ($1 == "recursion" || $1 == "dnssec-validation") {
    value = substr($2, 1, length($2) - 1)
    if (value != "yes" && value != "no" && value != "auto") value = "other"
    printf "%s\t%s\n", $1, value
  }'
"""
    script = script.replace("BIND_CONFS", " ".join(BIND_CONFS))
    return ReadCommand(("sh", "-c", script), SETTINGS_TIMEOUT_SECONDS)


def tomcat_files() -> ReadCommand:
    """Read Tomcat's settings files, for the probe that works out what it uses (CHK-01, CHK-06).

    No command tells what Tomcat uses. The files come from places fixed here, never from a path in
    the settings. `\\036` begins each part: the name of a Tomcat, what the part is of and how it
    went, separated by tabs, and then the text if that is `read`. It is of:

    - `server.xml` and `web.xml`: the files of that Tomcat.
    - `app` and `tomcat`: the web.xml and the tomcat-web.xml of an app, always both and in this
      order. No app is named.
    - `apps`: something of the apps is not known.

    It went `read`, `missing`, `denied`, `skipped` if the file is too large or may hold keys by
    its name or by the name a link leads to, or `elsewhere` if the settings may be in a place this
    does not read, such as a .war that is not unpacked. A Tomcat named `?` stands for those in
    other places. The files that describe an app (context.xml) may hold passwords, so only whether
    they have one of three names is told. tomcat-users.xml is never opened. What this prints must
    not leave the probe (CHK-06).
    """
    script = r"""
LC_ALL=C; export LC_ALL
part() { printf '\036%s\t%s\t%s\n' "$name" "$1" "$2"; }
give() {
  if [ ! -e "$2" ]; then part "$1" missing; return; fi
  case "$(readlink -f "$2")" in ''|UNREAD) part "$1" skipped; return ;; esac
  if [ ! -r "$2" ]; then part "$1" denied; return; fi
  if [ ! -f "$2" ] || [ "$(wc -c < "$2")" -gt BYTES ]; then part "$1" skipped; return; fi
  part "$1" read; tr -d '\036' < "$2"; echo
}
opens() { [ -r "$1" ] && [ -x "$1" ]; }
describes() {
  if [ -e "$1" ] && [ ! -r "$1" ]; then part apps denied
  elif [ -f "$1" ] && grep -qE "$2" "$1"; then part apps elsewhere; fi
}
others() { name='?'; part server.xml elsewhere; part web.xml elsewhere; }
for other in OTHERS/*/; do if [ -d "$other" ]; then others; break; fi; done
for conf in CONFS; do
  [ -d "$conf" ] || continue
  name=${conf##*/}
  case "$name" in *[!A-Za-z0-9._-]*) others; continue ;; esac
  if ! opens "$conf"; then part server.xml denied; part web.xml denied; continue; fi
  [ -e "$conf/server.xml" ] || continue
  give server.xml "$conf/server.xml"
  give web.xml "$conf/web.xml"
  for host in "$conf"/*/ "$conf"/*/*/; do
    if [ -d "$host" ] && ! opens "$host"; then part apps denied; fi
  done
  for each in "$conf"/*/*/web.xml.default; do
    if [ -e "$each" ]; then part apps elsewhere; fi
  done
  for each in "$conf/context.xml" "$conf"/*/*/context.xml.default "$conf"/*/*/*.xml; do
    describes "$each" 'docBase|altDDName|defaultWebXml'
  done
  known=; count=0
  for apps in APPS; do
    [ -d "$apps" ] || continue
    known=1
    if ! opens "$apps"; then part apps denied; continue; fi
    for app in "$apps"/* "$apps"/.[!.]*; do
      if [ ! -d "$app" ]; then
        case "$app" in *.war) [ -d "${app%.war}" ] || part apps elsewhere ;; esac
        continue
      fi
      count=$((count + 1))
      if [ "$count" -gt MOST ]; then part apps elsewhere; break; fi
      for folder in "$app" "$app/META-INF" "$app/WEB-INF"; do
        if [ -d "$folder" ] && [ ! -x "$folder" ]; then part apps denied; continue 2; fi
      done
      describes "$app/META-INF/context.xml" 'altDDName|defaultWebXml'
      [ -d "$app/WEB-INF" ] || continue
      give app "$app/WEB-INF/web.xml"
      give tomcat "$app/WEB-INF/tomcat-web.xml"
    done
  done
  [ -n "$known" ] || part apps elsewhere
done
"""
    apps = " ".join(f'"{place.replace("NAME", "$name")}"' for place in TOMCAT_APPS)
    script = (
        script.replace("OTHERS", TOMCAT_OTHERS)
        .replace("CONFS", TOMCAT_CONFS)
        .replace("APPS", apps)
        .replace("UNREAD", "|".join(SECRET_PATHS))
        .replace("BYTES", str(TOMCAT_FILE_BYTES))
        .replace("MOST", str(TOMCAT_APP_COUNT))
    )
    return ReadCommand(("sh", "-c", script), SETTINGS_TIMEOUT_SECONDS)


def nginx_files() -> ReadCommand:
    """Read nginx's settings files, for the probe that works out what nginx uses (CHK-01, CHK-06).

    nginx itself is not asked: testing its settings (`nginx -t`, `-T`) may make its pid and log
    files, and fails without root. The files come from places fixed here, never from an `include`
    of the server: NGINX_PLACES, with links followed. Each is `\\036`, `+` and its path on a line,
    then its text; one that is not read is `\\036`, `-` and its path. Files that may hold secrets by
    their name, or by the name a link leads to, are not read, nor are modules (NGINX_UNREAD) and
    files larger than NGINX_FILE_BYTES. `\\036!` says that some names could not be listed. It
    exits 3 if the server has no nginx.conf. What it prints must not leave the probe (CHK-06).
    """
    unread = "|".join((*SECRET_PATHS, *NGINX_UNREAD))
    script = r"""
LC_ALL=C; export LC_ALL
[ -e NGINX_CONF ] || exit 3
set --
for place in PLACES; do [ -e "$place" ] && set -- "$@" "$place"; done
{ find -L "$@" -maxdepth DEPTH -type f -print 2>/dev/null || echo '!'; } | {
  count=0
  while IFS= read -r file; do
    case "$file" in /*) ;; *) printf '\036!\n'; continue ;; esac
    count=$((count + 1))
    if [ "$count" -gt MOST ]; then printf '\036!\n'; break; fi
    real=$(readlink -f "$file")
    read=+
    for name in "$file" "$real"; do case "$name" in ''|UNREAD) read=- ;; esac; done
    if [ ! -r "$file" ] || [ "$(wc -c < "$file")" -gt BYTES ]; then read=-; fi
    printf '\036%s%s\n' "$read" "$file"
    if [ "$read" = + ]; then tr -d '\036' < "$file"; echo; fi
  done
}
"""
    script = (
        script.replace("NGINX_CONF", NGINX_CONF)
        .replace("PLACES", " ".join(NGINX_PLACES))
        .replace("MOST", str(NGINX_FILES))
        .replace("UNREAD", unread)
        .replace("BYTES", str(NGINX_FILE_BYTES))
        .replace("DEPTH", str(NGINX_DEPTH))
    )
    return ReadCommand(("sh", "-c", script), SETTINGS_TIMEOUT_SECONDS)


def service_status(name: str) -> ReadCommand:
    """Read whether a service is installed and running, for systemd and OpenRC.

    Prints `manager` and which one answered, each on a line with a tab. For systemd, `load` and
    `active` as `systemctl show -p LoadState` and `systemctl is-active` print them; for OpenRC,
    `exists` (yes or no) and `status`, the exit code of `rc-service NAME status`. Exits 1 where
    neither is found. The name is one argument, never code; one that is not a service name raises
    ValueError.
    """
    if not SERVICE_NAME.fullmatch(name):
        raise ValueError("Not a service name")
    script = (
        "if command -v systemctl >/dev/null 2>&1; then"
        ' printf "manager\tsystemd\n";'
        ' printf "load\t%s\n" "$(systemctl show -p LoadState -- "$1" 2>/dev/null)";'
        ' printf "active\t%s\n" "$(systemctl is-active -- "$1" 2>/dev/null)";'
        " elif command -v rc-service >/dev/null 2>&1; then"
        ' printf "manager\topenrc\n";'
        ' if rc-service --exists "$1" >/dev/null 2>&1; then'
        ' printf "exists\tyes\n"; rc-service "$1" status >/dev/null 2>&1;'
        ' printf "status\t%s\n" "$?";'
        ' else printf "exists\tno\n"; fi;'
        " else exit 1; fi"
    )
    return ReadCommand(("sh", "-c", script, "sh", name), STATUS_TIMEOUT_SECONDS)


def running_services() -> ReadCommand:
    """List the systemd services and sockets that are active, one a line with its name first."""
    return ReadCommand(
        (
            "systemctl",
            "list-units",
            "--type=service,socket",
            "--state=active,activating,reloading,deactivating",
            "--plain",
            "--no-legend",
            "--no-pager",
            "--full",
        ),
        STATUS_TIMEOUT_SECONDS,
    )


def kernel_setting(name: str) -> ReadCommand:
    """Read a kernel setting, such as net.ipv4.tcp_sack, from /proc/sys.

    Messages are in English, so a setting this kernel does not have can be told from one the
    account may not read. A name that is not a setting's raises ValueError.
    """
    if not KERNEL_SETTING.fullmatch(name):
        raise ValueError("Not a kernel setting")
    path = f"/proc/sys/{name.replace('.', '/')}"
    return ReadCommand(("env", "LC_ALL=C", "cat", path), STATUS_TIMEOUT_SECONDS)


def user_namespaces() -> ReadCommand:
    """Read whether the kernel has user namespaces, and the limits on who may make one.

    One line each, a name and a value separated by a tab: `support` and yes or no, and each limit
    the kernel has with its number. user.max_user_namespaces is every kernel's since 4.9, and
    kernel.unprivileged_userns_clone Debian's and Ubuntu's. It fails if a limit cannot be read. The
    script is fixed, and no namespace is made to find out.
    """
    script = (
        "if [ -e /proc/self/ns/user ]; then printf 'support\\tyes\\n'; "
        "else printf 'support\\tno\\n'; fi; "
        "for limit in user/max_user_namespaces kernel/unprivileged_userns_clone; do "
        'if [ -e "/proc/sys/$limit" ]; then value=$(cat "/proc/sys/$limit") || exit 1; '
        'printf \'%s\\t%s\\n\' "$limit" "$value"; fi; done'
    )
    return ReadCommand(("sh", "-c", script), STATUS_TIMEOUT_SECONDS)


def kernel_modules() -> ReadCommand:
    """List the modules in the running kernel, one name a line: those loaded, and those built in.

    A module built in is never in /proc/modules, so without the second list its absence there would
    pass for safe. It fails if either cannot be read. The script is fixed.
    """
    script = (
        "loaded=$(awk '{ print $1 }' /proc/modules) && "
        'built_in=$(cat "/lib/modules/$(uname -r)/modules.builtin") && '
        "printf '%s\\n' \"$loaded\" && "
        "printf '%s\\n' \"$built_in\" | awk -F/ '{ sub(/\\.ko$/, \"\", $NF); print $NF }'"
    )
    return ReadCommand(("sh", "-c", script), STATUS_TIMEOUT_SECONDS)


def blocked_modules() -> ReadCommand:
    """List the modules modprobe never loads, one name a line.

    Those are the ones its configuration masks, or replaces with a command that does nothing
    (modprobe.d(5)). Only their names leave the server: other lines may hold any command, and a
    warning may quote one. --showconfig prints the configuration and loads nothing. modprobe is
    outside many accounts' PATH.
    """
    script = (
        'PATH="$PATH:/usr/sbin:/sbin"; config=$(modprobe --showconfig 2>/dev/null) || exit 1; '
        "printf '%s\\n' \"$config\" | awk '"
        '$1 == "mask" || '
        '($1 == "install" && NF == 3 && $3 ~ /^(\\/usr)?\\/bin\\/(true|false)$/) { print $2 }\''
    )
    return ReadCommand(("sh", "-c", script), STATUS_TIMEOUT_SECONDS)
