from agent.remediation.simulation import Simulation
from agent.remediation.simulation_outcome import SimulationOutcome
from agent.remediation.upgrade_target import UpgradeTarget
from agent.storage import Database

_COLUMNS = "outcome, installed, upgraded, removed, reason, image, tested_at"


class UpgradeTestStore:
    """Simulated upgrades, so the same package version of a release is tested once (#60).

    Only passed and failed simulations are kept: an unknown one is tried again, as a test
    environment may be set up later (CHK-04). A kept simulation is never changed.
    """

    def __init__(self, database: Database) -> None:
        self.database = database

    def get(self, target: UpgradeTarget) -> Simulation | None:
        with self.database.transaction() as connection:
            row = connection.execute(
                f"SELECT {_COLUMNS} FROM upgrade_tests"
                " WHERE ecosystem = %s AND package = %s AND version = %s",
                (target.ecosystem, target.package, target.version),
            ).fetchone()
        if row is None:
            return None
        outcome, installed, upgraded, removed, reason, image, tested_at = row
        return Simulation(
            SimulationOutcome(outcome),
            tuple(installed),
            tuple(upgraded),
            tuple(removed),
            reason,
            image,
            tested_at,
        )

    def add(self, target: UpgradeTarget, simulation: Simulation) -> None:
        """Keep a passed or failed simulation. One kept already for the target stays.

        Raises ValueError for an unknown simulation, or one without its image and time.
        """
        if simulation.outcome is SimulationOutcome.UNKNOWN:
            raise ValueError("An unknown simulation is not kept")
        if not simulation.image or simulation.tested_at is None:
            raise ValueError("A kept simulation names its image and when it ran")
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT INTO upgrade_tests (ecosystem, package, version, "
                f"{_COLUMNS}) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
                " ON CONFLICT (ecosystem, package, version) DO NOTHING",
                (
                    target.ecosystem,
                    target.package,
                    target.version,
                    simulation.outcome,
                    list(simulation.installed),
                    list(simulation.upgraded),
                    list(simulation.removed),
                    simulation.reason,
                    simulation.image,
                    simulation.tested_at,
                ),
            )
