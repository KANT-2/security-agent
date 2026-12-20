from agent.storage import Database


class ResultDeliveryStore:
    """Whether each user receives scheduled scan results in their main conversation (WEB-02).

    Choices are only added; the latest is in force. A user who never chose receives them. Only
    the settings page changes it, never the model: with nobody receiving results and no channel,
    the scheduled scan stops (AGT-04, OPS-01).
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def receives(self, user_id: int) -> bool:
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT receive FROM result_deliveries WHERE user_id = %s ORDER BY id DESC LIMIT 1",
                (user_id,),
            ).fetchone()
        return True if row is None else row[0]

    def choose(self, user_id: int, receive: bool) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO result_deliveries (user_id, receive) VALUES (%s, %s)",
                (user_id, receive),
            )
