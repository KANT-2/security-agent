from enum import StrEnum


class ClassificationStatus(StrEnum):
    """Where one vulnerability stands in classification, for administrators (AGT-05).

    The first that fits, in this order, as the classifier decides (classification-admin-api.md).
    """

    # A MAL- record: code answers "matching is enough", whatever an administrator set.
    BY_CODE = "by_code"
    # An administrator set the answer, since it was last asked again.
    DECIDED = "decided"
    # The model answered the question as it is now.
    ANSWERED = "answered"
    # The question as it is now failed too often in a row: it is not asked again.
    NEEDS_PERSON = "needs_person"
    # The question as it is now was asked without an answer. It is asked in the next run.
    UNCLASSIFIED = "unclassified"
    # The question as it is now was not asked yet.
    NOT_ASKED = "not_asked"
