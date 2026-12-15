import re

import psycopg

from agent.storage import Database
from agent.users.user_error import UserError

KEY = re.compile(r"[a-z][a-z_]{0,31}")
MAX_VALUE = 64


class PreferenceStore:
    """How each user wants answers, such as the language (#47).

    Values are short settings, never free sentences, so text the model was shown cannot be saved
    here as instructions (SEC-06). Which keys and values are allowed is decided by #47; this store
    only keeps their shape.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def get(self, user_id: int) -> dict[str, str]:
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT key, value FROM user_preferences WHERE user_id = %s ORDER BY key",
                (user_id,),
            ).fetchall()
        return dict(rows)

    def set(self, user_id: int, key: str, value: str) -> None:
        """Raises UserError if the key or the value has another shape, or there is no such user."""
        if not KEY.fullmatch(key):
            raise UserError("A preference key is up to 32 lowercase letters and underscores")
        if len(value) > MAX_VALUE or not value.isprintable() or not value.strip():
            raise UserError(f"A preference value is 1 to {MAX_VALUE} printable characters")
        with self.database.transaction() as connection:
            try:
                connection.execute(
                    "INSERT INTO user_preferences (user_id, key, value) VALUES (%s, %s, %s)"
                    " ON CONFLICT (user_id, key) DO UPDATE SET value = EXCLUDED.value",
                    (user_id, key, value),
                )
            except psycopg.errors.ForeignKeyViolation:
                raise UserError(f"There is no user {user_id}") from None

    def clear(self, user_id: int) -> None:
        with self.database.transaction() as connection:
            connection.execute("DELETE FROM user_preferences WHERE user_id = %s", (user_id,))
