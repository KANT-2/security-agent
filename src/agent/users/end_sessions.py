import psycopg


def end_sessions(connection: psycopg.Connection, user_id: int) -> None:
    """Sign a user out everywhere, in the caller's transaction."""
    connection.execute(
        "UPDATE user_sessions SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL",
        (user_id,),
    )
