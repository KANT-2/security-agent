"""Write the web API's OpenAPI document to the given path, to generate the frontend's types."""

import json
import sys
import tempfile
from pathlib import Path

from agent.application import Application
from agent.storage import Database
from agent.web import create_app


def main() -> None:
    with tempfile.TemporaryDirectory() as data:
        spec = create_app(Application(Path(data), Database(""))).openapi()
    Path(sys.argv[1]).write_text(json.dumps(spec, indent=2) + "\n")


if __name__ == "__main__":
    main()
