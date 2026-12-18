import logging

GO = "/go/"


class GoAddressFilter(logging.Filter):
    """Hides the address in access log lines for /go/<address> (#133).

    The address was written by a model and may carry what it knows, so the log keeps only that a
    warning page was opened. uvicorn's access records give the path as their third argument.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) > 2:
            path = args[2]
            if isinstance(path, str) and path.startswith(GO):
                record.args = (*args[:2], f"{GO}…", *args[3:])
        return True
