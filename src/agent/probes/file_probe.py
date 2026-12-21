from agent.access import NO_RULE, CommandResult, RootRequest, Target, commands
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.probe import Probe
from agent.results import UnknownError, UnknownReason

# What the file probe reads without parsing the contents, all that a secret file allows, and the
# shape of each (CHK-06, 2026-12-19). Owners and groups are names, as standards name them and as
# they stay from one distribution to another; mode is the number of the permission bits.
FILE_ATTRIBUTES = {
    "exists": FactType.BOOLEAN,
    "type": FactType.CHOICE,
    "owner": FactType.TEXT,
    "group": FactType.TEXT,
    "mode": FactType.NUMBER,
}

# The kinds of file, by what `stat` calls them. Links are followed, so a link is the kind it
# points to.
KINDS = {
    "regular file": "file",
    "regular empty file": "file",
    "directory": "directory",
    "socket": "socket",
    "fifo": "fifo",
    "character special file": "character device",
    "block special file": "block device",
}
FILE_KINDS = tuple(dict.fromkeys(KINDS.values()))

# What stat says when there is no file, and when the account may not reach it.
MISSING = ("No such file or directory", "Not a directory")
DENIED = "Permission denied"


class FileProbe(Probe):
    name = "file"
    label = "File attributes and settings"

    async def read(self, target: Target, spec: FactSpec) -> Value:
        """Read an attribute of the file at `spec.subject`, or one of its settings.

        Without a parser, `spec.key` is one of exists, type, owner, group and mode. With a parser,
        the contents are parsed in memory, only the value of `spec.key` is kept, and the contents
        are dropped (CHK-06). Secret files are never read, only their attributes: refuse contents
        when `spec.secret` or when the path resolved on the server is secret, so a link to a secret
        file is not followed.

        Use target.root only when the spec needs root or the scan account has no permission (SRV-05),
        with RootRequest(target.server.name, spec.name, spec.subject): the user decides on exactly
        that request.

        Links are followed. A file that is not there exists not, and has no other attribute. There
        are no parsers: a setting a program reads from several files, with defaults of its own,
        has a probe of that program, such as SambaProbe and NginxProbe (CHK-01, 2026-12-21).
        """
        if spec.parser:
            # Checked before anything runs: no command reads the contents of a file (CHK-06).
            detail = "a secret file is never read" if spec.secret else "there are no parsers"
            raise UnknownError(spec.name, UnknownReason.NOT_COLLECTED, detail)
        if spec.key not in FILE_ATTRIBUTES:
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not a file attribute")
        status = await _status(target, spec)
        if spec.key == "exists":
            return status is not None
        if status is None:
            raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "there is no such file")
        return status[spec.key]


async def _status(target: Target, spec: FactSpec) -> dict[str, Value] | None:
    """The attributes of the file, or None if there is none. Raises UnknownError otherwise."""
    if not spec.subject.startswith("/"):
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "not an absolute path")
    if not spec.root:
        result = await target.session.run(commands.file_status(spec.subject))
        if result.exit_code == 0 or DENIED not in result.stderr:
            return _parse(result, spec)
    # The account may not reach it: only root can, through the file's own sudo rule and with the
    # user's leave (SRV-05).
    if not commands.SUDO_PATH.fullmatch(spec.subject):
        raise UnknownError(spec.name, UnknownReason.ROOT_REQUIRED, NO_RULE)
    request = RootRequest(target.server.name, spec.name, spec.subject)
    result = await target.root.run(request, commands.root_file_status(spec.subject))
    return _parse(result, spec)


def _parse(result: CommandResult, spec: FactSpec) -> dict[str, Value] | None:
    """Read what stat printed in FILE_STATUS_FORMAT. Nothing of it is put in a message."""
    if result.exit_code != 0:
        if any(message in result.stderr for message in MISSING):
            return None
        if DENIED in result.stderr:
            raise UnknownError(spec.name, UnknownReason.PERMISSION_DENIED)
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "stat failed")
    fields = result.stdout.rstrip("\n").split(" ", 5)
    if len(fields) != 6 or fields[5] not in KINDS:
        raise UnknownError(spec.name, UnknownReason.COLLECTION_FAILED, "unexpected stat output")
    mode, uid, gid, owner, group, kind = fields
    try:
        bits = int(mode, 8)
    except ValueError:
        raise UnknownError(
            spec.name, UnknownReason.COLLECTION_FAILED, "unexpected stat output"
        ) from None
    return {
        "type": KINDS[kind],
        # A number without a name keeps its number.
        "owner": uid if owner == "UNKNOWN" else owner,
        "group": gid if group == "UNKNOWN" else group,
        "mode": bits,
    }
