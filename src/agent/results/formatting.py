from agent.results.server_report import ServerReport


def format_report(report: ServerReport) -> str:
    """Render a report as text for the command line, alerts and the model.

    Malicious packages come first (VUL-05). Every unknown is listed with its reason (CHK-04). Show
    when the snapshot was collected, and the version of each check.
    """
    raise NotImplementedError
