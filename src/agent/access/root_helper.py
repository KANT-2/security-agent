import re

from agent.access.commands import (
    FILE_STATUS_FORMAT,
    ROOT_ALLOW_LIST,
    ROOT_HELPER,
    ROOT_HELPER_REFUSED,
)
from agent.access.secret_paths import SECRET_PATHS
from agent.servers import Server

# A user name sudo reads as it is. Anything else could change the meaning of the rule.
SUDO_USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")

# Where the sudo rule is installed.
SUDO_RULE = "/etc/sudoers.d/vuln-agent-read"

# The helper. It is POSIX sh, so it runs wherever the server has a shell; it starts only readlink,
# stat, cat, journalctl, head and awk. Its own PATH keeps the check account from choosing them.
_HELPER = r"""#!/bin/sh
# vuln-agent read helper, protocol 1 (SRV-05). sudo runs it as root for the check account only.
# It only reads:
#   version       print the protocol version
#   stat PATH     print the attributes of a file on the allow list, as the agent reads them
#   read PATH     print a file on the allow list, unless it may hold secrets
#   sshd-logins   print when sshd accepted each login since this boot, and with which key
# Anything else is refused with exit code @REFUSED@.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
ALLOW=@ALLOW_LIST@

refuse() {
  echo "vuln-agent-read: $1" >&2
  exit @REFUSED@
}

# The real path of an absolute path, after every symbolic link and every '..'.
real() {
  case "$1" in /*) readlink -f -- "$1" 2>/dev/null ;; esac
}

# Whether the real path of $1 is the real path of an entry of the allow list.
allowed() {
  target=$(real "$1")
  [ -n "$target" ] && [ -r "$ALLOW" ] || return 1
  while IFS= read -r entry || [ -n "$entry" ]; do
    case "$entry" in /*) ;; *) continue ;; esac
    [ "$(real "$entry")" = "$target" ] && return 0
  done < "$ALLOW"
  return 1
}

# Whether a path may hold secrets, by the same patterns as the agent (CHK-06).
secret() {
  case "$1" in
    @SECRET_PATTERNS@) return 0 ;;
  esac
  return 1
}

[ $# -ge 1 ] || refuse "no operation"
operation=$1
shift
case "$operation" in
  version)
    [ $# -eq 0 ] || refuse "version takes no argument"
    echo 1
    ;;
  stat)
    [ $# -eq 1 ] || refuse "stat takes one path"
    allowed "$1" || refuse "the path is not on the allow list"
    exec stat -c '@STAT_FORMAT@' -- "$(real "$1")"
    ;;
  read)
    [ $# -eq 1 ] || refuse "read takes one path"
    allowed "$1" || refuse "the path is not on the allow list"
    target=$(real "$1")
    if secret "$1" || secret "$target"; then refuse "the file may hold secrets"; fi
    # Not a device or a pipe that would never end.
    [ -f "$target" ] || refuse "not a regular file"
    # Open it, then make sure the file opened is the one checked: a folder above it that someone
    # changed in between could have led to another file.
    command exec 3< "$target" || refuse "the file could not be opened"
    [ "$(readlink "/proc/$$/fd/3")" = "$target" ] || refuse "the file changed while it was read"
    exec cat <&3
    ;;
  sshd-logins)
    [ $# -eq 0 ] || refuse "sshd-logins takes no argument"
    command -v journalctl >/dev/null 2>&1 || { echo "vuln-agent-read: no journal" >&2; exit 1; }
    first=$(journalctl -b -q --no-pager -o short-unix | head -n 1)
    since=${first%%[!0-9]*}
    [ -n "$since" ] || { echo "vuln-agent-read: the journal has no record of this boot" >&2; exit 1; }
    printf 'since\t%s\n' "$since"
    # Only sshd's records, and of them only the time and the key of each accepted login. A line
    # reads TIME HOST sshd[PID]: Accepted METHOD for USER from ADDRESS port PORT ssh2[: TYPE KEY].
    # Only the message's own first words count: a user name cannot make a line that does.
    { journalctl -b -q --no-pager -o short-unix _COMM=sshd _COMM=sshd-session _COMM=sshd-auth \
        || echo '#failed'; } | awk '
      $0 == "#failed" { failed = 1; next }
      $4 == "Accepted" && $6 == "for" {
        at = $1; sub(/[^0-9].*/, "", at)
        key = "password"
        for (i = 7; i <= NF; i++) if ($i ~ /^SHA256:[A-Za-z0-9+\/]+$/) { key = $i; break }
        if (at != "") printf "%s\t%s\n", at, key
      }
      END { if (failed) exit 1 }'
    ;;
  *)
    refuse "unknown operation"
    ;;
esac
"""

_INSTALLER = """#!/bin/sh
# Install the vuln-agent read helper on @NAME@ (SRV-05).
# Review this script, then run it on the server as root. It writes three files:
#   @HELPER_PATH@   the helper, which only reads
#   @ALLOW_LIST@   the files it may read: add one absolute path per line
#   @SUDO_RULE@   lets @USER@ run the helper as root, and nothing else
# To take it away, delete the three files.
set -eu
umask 022
install -d -m 0755 @HELPER_DIR@ @ALLOW_DIR@
cat > @HELPER_PATH@.new <<'VULN_AGENT_HELPER'
@HELPER_BODY@VULN_AGENT_HELPER
chmod 0755 @HELPER_PATH@.new
mv @HELPER_PATH@.new @HELPER_PATH@
if [ ! -e @ALLOW_LIST@ ]; then
  cat > @ALLOW_LIST@ <<'VULN_AGENT_ALLOW'
# Files the vuln-agent read helper may read as root, one absolute path per line.
# Add a file here once you allow reading it in vuln-agent. Lines without a leading / are skipped.
VULN_AGENT_ALLOW
fi
rule=$(mktemp)
cat > "$rule" <<'VULN_AGENT_SUDO'
@SUDO_BODY@VULN_AGENT_SUDO
visudo -cf "$rule"
install -m 0440 "$rule" @SUDO_RULE@
rm -f "$rule"
echo "Installed. As @USER@, this prints 1: sudo -n @HELPER_PATH@ version"
"""


def render_root_helper(server: Server) -> str:
    """Render the read helper, its allow list and the sudo rule for an administrator to install.

    The helper compares the real path, after following symbolic links, with the allow list, and
    reads the file it opened only if that is the file it checked. It only returns attributes,
    never contents, for secret files. It also reads sshd's authentication
    records, which tell whether a snapshot can still be trusted (CHK-06): from the journal since
    this boot, with fixed arguments that give sshd's records and no other service's. The sudo rule
    names the helper alone, with no wildcards; the helper checks its own arguments.

    It is one shell script the administrator reviews and runs on the server as root; the agent
    installs nothing (SRV-03). An allow list already there is kept. Raises ValueError for a user
    name sudo would not read as it is.
    """
    if not SUDO_USER.fullmatch(server.user):
        raise ValueError(f"The user of {server.name} cannot be named in a sudo rule")
    helper = _fill(
        _HELPER,
        ALLOW_LIST=ROOT_ALLOW_LIST,
        REFUSED=str(ROOT_HELPER_REFUSED),
        STAT_FORMAT=FILE_STATUS_FORMAT,
        SECRET_PATTERNS="|".join(SECRET_PATHS),
    )
    # Run without a terminal: the agent's key gets none (SRV-03).
    rule = f"Defaults!{ROOT_HELPER} !requiretty\n{server.user} ALL=(root) NOPASSWD: {ROOT_HELPER}\n"
    return _fill(
        _INSTALLER,
        HELPER_BODY=helper,
        SUDO_BODY=rule,
        HELPER_PATH=ROOT_HELPER,
        HELPER_DIR=ROOT_HELPER.rsplit("/", 1)[0],
        ALLOW_LIST=ROOT_ALLOW_LIST,
        ALLOW_DIR=ROOT_ALLOW_LIST.rsplit("/", 1)[0],
        SUDO_RULE=SUDO_RULE,
        NAME=server.name,
        USER=server.user,
    )


def _fill(template: str, **values: str) -> str:
    """Put each value in place of its @NAME@, in one pass: no value is read for markers again."""
    return re.sub(r"@([A-Z_]+)@", lambda marker: values[marker.group(1)], template)
