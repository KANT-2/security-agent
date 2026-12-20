from pydantic import BaseModel

from agent.users import User


class PageUser(BaseModel):
    """The user the page is for (WEB-01). `admin` users see the servers and the users pages and
    make the administrator's decisions.
    """

    login: str
    admin: bool

    @classmethod
    def of(cls, user: User) -> "PageUser":
        return cls(login=user.login, admin=user.is_admin)
