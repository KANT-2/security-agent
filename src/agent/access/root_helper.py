from agent.servers import Server


def render_root_helper(server: Server) -> str:
    """Render the read helper, its allow list and the sudo rule for an administrator to install.

    The helper compares the real path, after following symbolic links, with the allow list. It only
    returns attributes, never contents, for secret files. It also reads sshd's authentication
    records, which tell whether a snapshot can still be trusted (CHK-06): from the log file on the
    allow list, or from the journal with fixed arguments that give sshd's records and no other
    service's. The sudo rule contains no wildcards.
    """
    raise NotImplementedError
