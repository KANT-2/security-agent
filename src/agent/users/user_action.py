from enum import StrEnum


class UserAction(StrEnum):
    SIGN_UP = "sign up"
    CREATE_ADMIN = "create admin"
    APPROVE = "approve"
    DISABLE = "disable"
    ROLE = "role"
    SETUP_CODE = "setup code"
