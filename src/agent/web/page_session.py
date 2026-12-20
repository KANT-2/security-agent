from pydantic import BaseModel

from agent.web.page_user import PageUser


class PageSession(BaseModel):
    """Whether the page needs signing in, and who it is for (WEB-01).

    In production `user` is None until someone signs in. In development (`production` false)
    nobody signs in and `user` is the first administrator, None until there is one.
    """

    production: bool
    user: PageUser | None
