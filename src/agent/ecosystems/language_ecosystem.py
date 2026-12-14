from agent.ecosystems.ecosystem import Ecosystem


class LanguageEcosystem(Ecosystem):
    """A language package registry."""

    def __init__(self, name: str) -> None:
        self.name = name

    def compare(self, first: str, second: str) -> int:
        raise NotImplementedError

    def normalize(self, package: str) -> str:
        raise NotImplementedError
