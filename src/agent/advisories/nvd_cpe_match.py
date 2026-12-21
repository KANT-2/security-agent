from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class NvdCpeMatch:
    """One CPE of an NVD configuration, with the versions it covers (#108).

    `vulnerable` is False for a CPE that is only a condition, such as the operating system a
    product runs on. The bounds are NVD's: empty when the record gives none. Without any bound,
    only the version in the CPE itself is covered, and `*` there means every version.
    """

    criteria: str
    vulnerable: bool
    start_including: str = ""
    start_excluding: str = ""
    end_including: str = ""
    end_excluding: str = ""
