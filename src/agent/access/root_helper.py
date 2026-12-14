from agent.servers import Server


def render_root_helper(server: Server) -> str:
    """Render the read helper, its allow list and the sudo rule for an administrator to install.

    The helper compares the real path, after following symbolic links, with the allow list. It only
    returns attributes, never contents, for secret files. The sudo rule contains no wildcards.
    """
    raise NotImplementedError
