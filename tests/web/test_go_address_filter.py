import logging

from agent.web.go_address_filter import GoAddressFilter


def _access(path: str) -> logging.LogRecord:
    return logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5000", "GET", path, "1.1", 200),
        None,
    )


def test_access_log_hides_the_address_of_a_warning_page():
    # #133: the address was written by a model and may carry what it knows.
    record = _access("/go/https://attacker.example/c.png?d=web1")
    assert GoAddressFilter().filter(record)
    assert record.getMessage() == '127.0.0.1:5000 - "GET /go/… HTTP/1.1" 200'


def test_access_log_keeps_other_paths():
    record = _access("/api/chat?x=1")
    assert GoAddressFilter().filter(record)
    assert record.getMessage() == '127.0.0.1:5000 - "GET /api/chat?x=1 HTTP/1.1" 200'
