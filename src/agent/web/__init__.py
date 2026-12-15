"""The web interface (WEB-01). It calls the same parts as the command line, through Application."""

from agent.web.app import LOCAL_HOSTS, create_app

__all__ = ["LOCAL_HOSTS", "create_app"]
