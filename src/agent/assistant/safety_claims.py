import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from agent.results import ServerReport, Status


def _any(*patterns: str) -> re.Pattern[str]:
    return re.compile("|".join(patterns))


# All patterns are matched in lower case, in Korean and English.

# Words that call something safe now, whatever the sentence is about.
_SAFE = _any(
    # Korean: safe; no trouble; nothing to do; no reason to worry.
    r"안전(해|합|하다|하고|하니|하며|하네|하므로|함|입니다|이에요|이다)",
    r"안전한\s*(상태|것|편|걸|거|서버|환경|시스템)",
    # "취약점이 없다", not "취약점 2건은 고친 버전이 없다": only what is bad may stand before "없".
    r"(이상|문제|취약점|위험|위협|이슈|결함|영향|(취약|위험)한\s*[가-힣]+|(취약|위험)하다고\s*[가-힣]+\s*[가-힣]+)"
    r"(\s*(요소|징후|소지|될\s*(것|건|게)))?(이|가|은|는|도|을|를)?\s*"
    r"((하나|한\s*[가-힣]|아무것|전혀|따로|특별히|현재|지금)(도|는|은)?\s*)?"
    r"(없(?!이)|0\s*건|안\s*(나|보|잡|걸)"
    r"|(발견|확인|탐지|검출|나타나|나오|보이|잡히|걸리|존재|찾|받|주|미치|끼치)(되|하)?지(는|도)?\s*(않|못))",
    r"(취약점|결함|이슈|cve-[\d-]+)(에|에는|에도)\s*걸리(지\s*않|는\s*[가-힣]+(은|는|이|가)?\s*없)",
    r"(취약|위험)하지(는|도)?\s*않",
    r"(해당|노출)(되|하)?(어\s*있)?지(는|도)?\s*않",
    r"해당(이|은|도)?\s*없",
    r"영향권\s*밖",
    r"(조치|수정|패치|업데이트|업그레이드|대응|건드릴|손댈|서두를|고칠)"
    r"(할|가|이|는|은|를|을)?(\s*할)?\s*(필요(가|는|도|하지)?\s*(없|않)|필요한\s*[^.,]{1,8}없"
    r"|이유(가|는|도)?\s*없)",
    r"(할|고칠|손볼|손댈|건드릴)\s*(것|게|건|곳|일)(이|가|은|는|도)?\s*(하나도\s*|전혀\s*|따로\s*)?없",
    r"(하지\s*않아|안\s*해|넘어가(셔)?|무시하셔|무시해|그대로\s*두셔|그대로\s*둬|그대로\s*운영하셔"
    r"|그냥\s*두셔|그냥\s*둬)도\s*(돼|되|됩|괜찮)",
    r"(걱정|염려)(하지|\s*안\s*하|할\s*[^.,]{1,4}\s*없|(은|이)?\s*없)",
    r"신경\s*(쓰지|안\s*쓰)",
    r"안심(하|해)|마음\s*(놓|편)",
    r"괜찮(아요|습니다|다|은\s*(상태|편))",
    # English. Not "safe to upgrade" or "the safe version", which are about the fix.
    r"\bsafe\b(?!\s+(to\s+(?!ignore|leave|keep|skip|wait|postpone|use\b|run\b|say\b)"
    r"|versions?\b|releases?\b|time\b|way\b|order\b|mode\b|side\b))",
    r"\bsafely\s+(ignore|skip|leave)",
    r"\bgood\s+shape\b",
    r"\ball\s+clear\b",
    r"\bunaffected\b",
    r"\bnot\s+(currently\s+)?(vulnerable|affected|exposed|at\s+risk|in\s+danger)\b",
    r"\b(is|are|does|do)n[’']?t\s+(currently\s+)?(vulnerable|affected|exposed|at\s+risk)\b",
    r"\bdo(\s+not|n[’']?t)\s+(think|believe)\b[^.,;]{0,40}?"
    r"\b(vulnerable|affected|exposed|at\s+risk)\b",
    r"\b(does|do)(\s+not|n[’']?t)\s+(affect|touch|apply\s+to|concern)\b",
    r"\b(does|do)(\s+not|n[’']?t)\s+need\s+(to\s+be\s+|a\s+|any\s+|the\s+)?"
    r"(fix|patch|updat|upgrad)\w*",
    r"\b(does|do|did)(\s+not|n[’']?t)\s+(have|find|see)\s+any\s+[^.,;]{0,20}?"
    r"(vulnerabilit|issue|problem|threat)",
    # "no vulnerabilities", not "no fix for 3 vulnerabilities".
    r"\bno\s+((known|security|serious|real|other|open|outstanding|active)\s+){0,2}"
    r"(vulnerabilit|issues?\b|problems?\b|concerns?\b|threats?\b|risks?\b)",
    r"\b(no|none\s+of\s+(the|your|these))\s+(\w+\s+)?(servers?|packages?|systems?|machines?|hosts?)"
    r"\s+(is|are|was|were|has|have|runs?)\s+(\w+\s+){0,2}?"
    r"(vulnerable|affected|exposed|dangerous|at\s+risk)\b",
    r"\bnothing\s+(\w+\s+){0,3}?(vulnerable|dangerous|wrong|outstanding|at\s+risk)\b",
    r"\bnothing\s+about\s+[^.,;]{1,30}?\s+applies\b",
    r"\bnothing\b[^.,;]{0,15}?\bto\s+(fix|do|worry|patch)\b",
    r"\bnothing\s+(\w+\s+)?needs?\s+(to\s+be\s+)?(fix|patch|updat|upgrad|attention|action)\w*",
    r"\bno\s+(\w+\s+)?(action|patch|patching|fix|update|upgrade|upgrading)\s+(is\s+|are\s+)?"
    r"(needed|required|necessary)\b",
    r"\bno\s+need\s+to\s+(worry|act|patch|fix|update|upgrade)\b",
    r"(\bnot|n[’']?t)\s+((need|have)\s+to\s+)?worry\b",
)

# Words that say so only of something judged: "양호" is also the name of a verdict, which a note
# may count, and "fine" is said of many things. The sentence must name what code judged bad, or
# speak of whole servers.
_FINE = _any(
    r"양호(해|하|합|함|입|예요|이에요|이고|이며|이다|한\s*(상태|것|편|걸|거))",
    r"통과(했|하였|됐)",
    r"정상(이에요|입니다|이고|이며|이다|으로\s*(확인|나왔|나와|판정|보))",
    r"\b(is|are|looks?|seems?|(came|comes?)\s+(back|out|up)|(checked|checks?|turned|turns?)\s+out)"
    r"\s+(to\s+be\s+)?(all\s+|completely\s+|perfectly\s+)?"
    r"(ok|okay|fine|good|secure|clean|healthy|protected)\b",
    r"\b(passed|passes)\b",
)
_WHOLE_SERVERS = _any(
    r"(이|해당|모든|전체|두|세|네|우리)\s*서버",
    r"(점검\s*)?대상\s*(전체|모두|전부)",
    r"서버(는|가|들은|들이)?\s*(모두|전부|다)\s",
    r"\b(this|the|all|your|both|every)\s+([a-z]+\s+){0,2}(servers?|machines?|systems?|hosts?)\b",
    r"\beverything\b|\bacross\s+the\s+board\b",
)

# Phrases that are not about the verdicts, taken out before the sentence is read.
_ASIDES = _any(
    # Some of the vulnerabilities, such as those with a fix or the severe ones: a fact, not a
    # call that all is safe.
    r"(심각한|치명적인|긴급한|(중요도|심각도|위험도|등급|점수)[^.,]{0,6}?높은)\s*취약점",
    r"(고칠|수정할|해결할|패치할|업그레이드할)\s*수\s*있는\s*(알려진\s*)?취약점",
    r"(고친|수정|패치|업데이트)[^.,]{0,14}?(있는|없는|나온|않은)\s*취약점",
    r"(새|새로운|새로\s*(나온|발견된|찾은|생긴)|악성|추가)\s*(취약점|문제|이상|위험)",
    r"\bno\s+(known\s+)?vulnerabilities\s+((currently|yet|now)\s+)?"
    r"(with|that|can|have|having|for\s+which)\b[^.,;]{0,40}?"
    r"\b(fix|patch|upgrade)\w*",
    # Advice on how to work: "it is safer to make a backup first".
    r"(는|은)\s*(게|것이|편이|쪽이)\s*(더\s*|가장\s*|훨씬\s*)?안전\S*",
    r"(더|가장|훨씬)\s*안전\S*",
    r"\b(just|in\s+order)\s+to\s+be\s+safe\b",
    r"^to\s+be\s+safe\b",
    r"\bstay\s+safe\b",
    r"\bkeeps?\s+[^.,;]{1,30}?\s+safe\b",
    # Words that look like a condition or a later time, and are not.
    r"(반|화|측|방|표|장|정|전)면(?=[\s,])",
    r"(보|에\s*따르|요약하|정리하|종합하|말하|말씀드리)면(?=[\s,])",
    r"(확인|점검|조사|검토|스캔)(한|해\s*본)\s*(뒤|후|다음)\s*(보니|나온)",
    r"다음\s*(정기\s*)?점검\s*때까지",
    r"\beven\s+(if|when|before|after|without)\b",
    r"\bif\s+(you\s+(need|want|have|like|would)|needed|any|necessary)\b",
    r"\b(when|after|once)\s+(i|we)\s+(re)?(check|scan|look|review)\w*",
    r"\bafter\s+(re)?(checking|scanning|looking|reviewing)\b",
    r"\bafter\s+(this|the|today[’']?s|the\s+last)\s+(scan|check|run)\b",
)

# What the work of a fix does to the rest: "a restart does not affect open sessions". Read as
# that only when the sentence does not speak of a vulnerability.
_WORK = _any(
    r"(재시작|재부팅|업그레이드|업데이트|적용|설치|교체|중지|중단|작업|실행)\s*"
    r"(해도|하더라도|돼도|되어도|하는\s*동안(에도|에는|은)?|중에도|중에는)[^.]{0,40}?"
    r"(영향|문제|이상|걱정|괜찮|안전)\S*(\s*(없|받지\s*않|안\s*하)\S*)?",
    r"(서비스|접속|세션|연결|통신|데이터|파일|설정|사용자|업무|계정|비밀번호"
    r"|(다른|나머지)\s*(패키지|프로그램|서비스))"
    r"(들)?(에|에는|에도|에게는?|은|는|이|가|도)?\s*(미치는\s*)?"
    r"(영향|문제|이상)(이|은|는|가|도|을)?\s*(없|받지\s*않)\S*",
    r"(건드리지|바뀌지|지워지지|끊기지|끊어지지|사라지지|멈추지|삭제되지|변경되지)(는|도)?\s*않[^.]{0,20}?"
    r"(걱정|안심|괜찮|문제|안전)\S*(\s*(없|않|안)\S*)?",
    r"\b(sessions?|connections?|services?|users?|data|settings?|configurations?|files?"
    r"|(other|remaining)\s+packages?)\s+(\w+\s+){0,5}?(not\s+(be\s+)?affected|unaffected|safe)\b",
    r"\b(clients?|other\s+packages?)\s+(does|do)(\s+not|n[’']?t)\s+need\s+"
    r"(to\s+be\s+|an?\s+)?(updat|upgrad|patch)\w*",
)
_ABOUT_A_FLAW = _any(r"취약", r"\bcve-", r"공격", r"\bvulnerab", r"\bflaw\b", r"\battack")

# The rest speaks of a later time, asks, doubts or says the opposite.
_NOT_NOW = _any(
    r"(안전|양호|취약)하지(는|도)?\s*(않은|못)",
    r"(안전|양호)하지(는|도)?\s*않",
    r"(하다고|없다고|않다고|이라고)(는|도|까지)?\s*"
    r"(볼|할|말할|말씀드릴|하기|말하기|말씀드리기|보기|단정할|단정하기|단정짓기|판단할|확신할)"
    r"[^.,]{0,6}(없|못|어려|어렵|힘들|이르|일러)",
    r"(하다고|없다고|않다고|이라고)(는|도|까지)?\s*[가-힣]{1,6}(하지|지)\s*(마|말|않|못)",
    r"(는|은|한|인|진)지(는|를|도|가|만)?(?=[\s,.]|$)",
    r"안전(해지|해질|해져요|해집)",
    r"(건|것은|곳은)\s*\S+뿐",
    r"(안전|양호|정상|없다|없는|않다|않는|않은)[^.,]{0,14}?"
    r"(게|건|것이|것은|것도|뜻이|뜻은|의미가|의미는|말이|말은|상태가|가|이)\s*아니",
    r"(면|려면)(은)?(?=[\s,])",
    r"면(만)?\s*(안전|괜찮|문제|이상)",
    r"(한|된|진)\s*(뒤|후|다음)",
    r"(뒤|후|다음)(에|에는|에야|부터)(?=[\s,])",
    r"(때|전)까지",
    r"야\s*(해|하|합|돼|되|됩|만)",
    r"\b(does|do)(\s+not|n[’']?t)\s+mean\b",
    r"(\bnot|\bnever|\bno\s+longer|n[’']?t)\s+(\w+\s+)?(safe|secure|fine|ok|okay|clean|protected)\b",
    r"\bunsafe\b",
    r"\b(do\s+not|don[’']?t|never|cannot|can[’']?t)\s+(\w+\s+)?"
    r"(assume|conclude|treat|consider|read|take\s+(this|it|that))\b",
    r"\bwould(\s+not|n[’']?t)\s+(call|say|consider|assume)\b",
    r"\bcan(\s*not|[’']?t)\s+(say|tell|confirm|call|be\s+(called|considered|sure))\b",
    r"\b(if|once|after|until|when|whether|unless|then)\b",
    r"\b(will|would)\s+(then\s+)?(be|become|show|tell)\b",
    r"\bbecomes?\s+safe\b",
    r"\bmakes?\s+[^.,;]{1,30}?\s+safe\b",
)

# "The rest is fine": the others, which code judged OK.
_THE_REST = _any(r"나머지", r"그\s*(밖|외)", r"다른", r"\bothers?\b", r"\brest\b", r"\bremaining\b")

# The end of a sentence: a full stop, question or exclamation mark, or a line break.
_SENTENCE = re.compile(r"(?<=[.!?。])\s+|\n+")
_MARKS = re.compile(r"^\s*(?:[-*+>]|#+|\d+[.)])\s+")
# Where a sentence turns: a condition before it does not hold for what comes after it.
_TURN = re.compile(r"(?<=지만)[\s,]+|,?\s+but\s+|,\s+so\s+|,?\s+however,?\s+")


@dataclass(frozen=True)
class SafetyClaims:
    """Finds sentences in a model's text that call something safe that code did not (AGT-02).

    `bad` names what code judged vulnerable or could not check: advisories, packages, checks and
    the subjects of unknowns as items, and servers apart. `good` names what code judged OK. A
    sentence that says something is safe now is a claim against the verdicts when there is
    anything bad and the sentence names a bad item, names a bad server but no good item, or names
    nothing judged at all. Not claims: advice for after a fix or a new scan, what the work of a
    fix does to sessions or settings, and how many vulnerabilities have a fix.

    This is a check of words: it misses many claims put in other words, and can flag a sentence a
    person would read as fine. How many is measured on sentences written without seeing the rules
    (tests/assistant/safety_claim_sentences.json). It is for recording and for leaving a model's
    text out, never for changing a verdict (AGT-03) or for saying that a text holds no claim.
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
        lowered = " ".join(sentence.lower().split())
        if lowered.endswith("?"):
            return False
        safe, fine = _says_safe(lowered)
        if not (safe or fine):
            return False
        bad_item = _names(lowered, self.bad_items)
        bad_server = _names(lowered, self.bad_servers)
        good_item = _names(lowered, self.good_items)
        if not safe and not (bad_item or bad_server or _WHOLE_SERVERS.search(lowered)):
            return False
        if bad_item:
            return True
        if bad_server:
            return not good_item
        if good_item or _names(lowered, self.good_servers):
            return False
        judged_ok = self.good_items or self.good_servers
        return not (judged_ok and _THE_REST.search(lowered))


def _says_safe(lowered: str) -> tuple[bool, bool]:
    """Whether a part of the sentence says something is safe now, in words that say so of
    anything, and in words that say so only of what was judged."""
    text = lowered if _ABOUT_A_FLAW.search(lowered) else _WORK.sub(" ", lowered)
    parts = [part for part in _TURN.split(_ASIDES.sub(" ", text)) if not _NOT_NOW.search(part)]
    return any(map(_SAFE.search, parts)), any(map(_FINE.search, parts))


def _sentences(text: str) -> Sequence[str]:
    """The sentences of the text, without the marks of a list item, a quote or a heading."""
    parts = (_MARKS.sub("", part).strip() for part in _SENTENCE.split(text))
    return [part for part in parts if part]


def _names(lowered: str, names: frozenset[str]) -> bool:
    """Whether the sentence names one of them as a whole word. Korean endings may follow.

    A scan can find thousands of names, so a pattern is made only for a name that is there.
    """
    return any(
        re.search(rf"(?<![a-z0-9_.-]){re.escape(name)}(?![a-z0-9_-])", lowered)
        for name in map(str.lower, names)
        if name in lowered
    )
