"""Small shared types and helpers, kept dependency-free to avoid circular imports."""
from dataclasses import dataclass
from functools import lru_cache

MULTI_PART_SLDS = frozenset({"co", "com", "org", "net", "gov", "ac", "edu"})


@dataclass(frozen=True)
class Finding:
    category: str
    severity: str  # info | low | medium | high
    message: str


def registrable_label(domain: str) -> str:
    """'mail.company.co.uk' -> 'company', 'company-support.com' -> 'company-support'."""
    labels = [label for label in domain.split(".") if label]
    if len(labels) >= 3 and labels[-2] in MULTI_PART_SLDS:
        return labels[-3]
    if len(labels) >= 2:
        return labels[-2]
    return labels[0] if labels else ""


@lru_cache(maxsize=16)
def load_lines(path: str) -> tuple:
    """Read a data file as lowercase, non-empty, stripped lines."""
    with open(path, encoding="utf-8") as fh:
        return tuple(line.strip().lower() for line in fh if line.strip() and not line.startswith("#"))
