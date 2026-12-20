from pydantic import BaseModel

from agent.users import Role


class RoleChoice(BaseModel):
    role: Role
