import re

# Characters a person reading the text does not see, but a model reads (#171, SEC-06):
# - control characters, but tab, line feed and carriage return, such as ESC
# - characters with no width or that hide a break: soft hyphen, Mongolian vowel separator, zero
#   width space, word joiner and the invisible operators, byte order mark
# - characters that change the order text is shown in: the Arabic letter mark, left-to-right and
#   right-to-left marks, embeddings, overrides and isolates
# - the deprecated format characters and the interlinear annotation characters
# - the tag characters, which can spell out hidden English words
# - the variation selectors supplement, which can carry hidden bytes
# The zero width joiner and non-joiner (U+200C, U+200D) stay: emoji and several scripts need them,
# and alone they say nothing. So do the variation selectors U+FE00 to U+FE0F, used by emoji.
# The list is written out, not read from Unicode categories, so a newer Python cannot change which
# text is changed, and with it the fingerprint of a classification question (#65).
_HIDDEN = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    "\u00ad\u180e\u200b\u2060-\u2064\ufeff"
    "\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
    "\u206a-\u206f\ufff9-\ufffb"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)


def visible_text(text: str) -> str:
    """Text from outside, with each character a person cannot see replaced by U+FFFD (SEC-06).

    One character for one, so where something was hidden stays visible to whoever reads the text
    later. Text without such characters comes back unchanged, Korean, tabs and line breaks
    included, so a classification question keeps its fingerprint (#65). This only helps: what
    the model may do is limited by its tools and the administrator's decisions, not by this.
    """
    return _HIDDEN.sub("\ufffd", text)
