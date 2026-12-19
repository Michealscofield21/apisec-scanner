"""Small helpers shared by several checks."""
import json
from difflib import SequenceMatcher

_MAX_COMPARE_CHARS = 5000


def same_content(a: str, b: str, fuzzy: bool = True, threshold: float = 0.9) -> bool:
    """True if two response bodies are effectively the same document.

    Exact match or JSON-equal. With ``fuzzy=True`` (for dynamic HTML pages with
    timestamps etc.) also at least ``threshold`` similar over the first few KB.
    Use ``fuzzy=False`` when near-identical documents must be told apart (two
    API objects that differ only by an ID are NOT the same object).
    """
    a, b = a or "", b or ""
    if a == b:
        return True
    try:
        if json.loads(a) == json.loads(b):
            return True
    except ValueError:
        pass
    if not fuzzy:
        return False
    return SequenceMatcher(None, a[:_MAX_COMPARE_CHARS], b[:_MAX_COMPARE_CHARS]).ratio() >= threshold
