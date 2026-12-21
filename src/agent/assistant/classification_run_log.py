from agent.scan import ScanRunLog


class ClassificationRunLog(ScanRunLog):
    """When each run that classifies new vulnerabilities began and how it ended (AGT-05), from the
    timer and from the command line."""

    table = "classification_runs"
