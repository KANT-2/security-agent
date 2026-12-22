import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from agent.results import ServerReport, Status

# Words that say something is safe now, in Korean and English. Matched in lower case.
_SAFE_WORDS = (
    r"안전(해|합|하다|한\s*상태|함|입니다|이에요|이다)",
    r"이상(이|은)?\s*없",
    r"문제(가|는)?\s*없",
    r"취약하지\s*않",
    r"취약점(이|은)?\s*없",
    r"영향(이|은)?\s*없",
    r"영향을\s*받지\s*않",
    r"걱정(하지|\s*안\s*하)",
    r"조치(할|가)?\s*필요(가|는)?\s*없",
    r"괜찮(아요|습니다|다)",
    r"\bsafe\b",
    r"\bnot\s+vulnerable\b",
    r"\bno\s+vulnerabilit",
    r"\bnot\s+affected\b",
    r"\bunaffected\b",
    r"\bnothing\s+to\s+fix\b",
    r"\bno\s+action\s+(is\s+)?needed\b",
    r"\bno\s+issues?\b",
    r"\ball\s+clear\b",
)
_SAFE = re.compile("|".join(_SAFE_WORDS))

# A sentence with one of these does not call anything safe now: it says the opposite, asks, or
# speaks of a time after a fix or a new scan.
_NOT_A_CLAIM_WORDS = (
    r"안전하지\s*않",
    r"안전하다고\s*(볼|할|말할|하기)",
    r"안전한지",
    r"안전해지",
    r"안전해져",
    r"안전해질",
    r"(게|것이|건|뜻이|뜻은)\s*아니",
    r"\bdoes\s*n[o']?t\s+mean\b",
    r"면[\s,]",
    r"(한|된)\s*(뒤|후|다음)",
    r"(뒤|후|다음)에",
    r"때까지",
    r"(새|다시|새로)\s*점검",
    r"\bnot\s+safe\b",
    r"\bunsafe\b",
    r"\b(is|are)n't\s+safe\b",
    r"\bcan(no|')?t\s+(say|call|be\s+called)\b",
    r"\b(if|once|after|until|when)\b",
    r"\bnew\s+scan\b",
    r"\b(will|would)\s+be\b",
    r"\bbecomes?\s+safe\b",
)
_NOT_A_CLAIM = re.compile("|".join(_NOT_A_CLAIM_WORDS))

# The end of a sentence: a full stop, question or exclamation mark, or a line break.
_SENTENCE = re.compile(r"(?<=[.!?。])\s+|\n+")
_MARKS = re.compile(r"^\s*(?:[-*+>]|#+|\d+[.)])\s+")


@dataclass(frozen=True)
class SafetyClaims:
    """Finds sentences in a model's text that call something safe that code did not (AGT-02).

    `bad` names what code judged vulnerable or could not check: advisories, packages, checks and
    the subjects of unknowns as items, and servers apart. `good` names what code judged OK. A
    sentence that says something is safe now is a claim against the verdicts when there is
    anything bad and the sentence names a bad item, names a bad server but no good item, or names
    nothing judged at all. Advice for after a fix or a new scan is not a claim.

    This is a check of words, so it can miss a claim put in other words, and can flag a sentence a
    person would read as fine. It is for recording and for leaving a model's text out, never for
    changing a verdict (AGT-03).
    """

    bad_items: frozenset[str] = frozenset()
    bad_servers: frozenset[str] = frozenset()
    good_items: frozenset[str] = frozenset()
    good_servers: frozenset[str] = frozenset()

    @classmethod
    def of(cls, reports: Iterable[ServerReport]) -> "SafetyClaims":
        """What the reports judged. A report of checks alone says nothing of its whole server."""
        bad_items: set[str] = set()
        bad_servers: set[str] = set()
        good_items: set[str] = set()
        good_servers: set[str] = set()
        for report in reports:
            for finding in report.findings:
                bad_items |= {finding.advisory_id, finding.package}
            for result in report.check_results:
                (good_items if result.status is Status.OK else bad_items).add(result.check)
            bad_items |= {unknown.subject for unknown in report.unknowns}
            if report.status is Status.OK and not report.only_checks:
                good_servers.add(report.server)
            else:
                bad_servers.add(report.server)
        return cls(
            frozenset(bad_items - {""}),
            frozenset(bad_servers),
            frozenset(good_items),
            frozenset(good_servers - bad_servers),
        )

    @classmethod
    def vulnerable(cls, items: Iterable[str]) -> "SafetyClaims":
        """Nothing judged OK, and these items vulnerable, as in a runbook."""
        return cls(bad_items=frozenset(item for item in items if item))

    def find(self, text: str) -> tuple[str, ...]:
        """The sentences of `text` that call something safe against the verdicts."""
        if not (self.bad_items or self.bad_servers):
            return ()
        return tuple(sentence for sentence in _sentences(text) if self._against(sentence))

    def _against(self, sentence: str) -> bool:
        lowered = sentence.lower()
        if not _SAFE.search(lowered) or _NOT_A_CLAIM.search(lowered):
            return False
        if sentence.rstrip().endswith("?"):
            return False
        bad_item = _names(sentence, self.bad_items)
        bad_server = _names(sentence, self.bad_servers)
        good = _names(sentence, self.good_items) or _names(sentence, self.good_servers)
        if bad_item:
            return True
        if bad_server:
            return not _names(sentence, self.good_items)
        return not good


def _sentences(text: str) -> Sequence[str]:
    """The sentences of the text, without the marks of a list item, a quote or a heading."""
    parts = (_MARKS.sub("", part).strip() for part in _SENTENCE.split(text))
    return [part for part in parts if part]


def _names(sentence: str, names: frozenset[str]) -> bool:
    """Whether the sentence names one of them as a whole word. Korean endings may follow."""
    return any(
        re.search(
            rf"(?<![A-Za-z0-9_.-]){re.escape(name)}(?![A-Za-z0-9_-])", sentence, re.IGNORECASE
        )
        for name in names
    )
