import pytest


@pytest.mark.parametrize("provider", ["anthropic", "openai", "google_genai"])
@pytest.mark.skip(reason="MDL-04: to do")
def test_refusal_is_recognized(provider):
    """An ordinary answer gives None."""
    raise NotImplementedError
