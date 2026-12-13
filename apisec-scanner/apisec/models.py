from dataclasses import asdict, dataclass, field

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    owasp: str
    endpoint: str
    detail: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def at_least(severity: str, threshold: str) -> bool:
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]
