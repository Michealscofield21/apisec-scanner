import json
from collections import Counter
from datetime import datetime, timezone

from .models import SEVERITY_RANK


def _summary(findings):
    counts = Counter(f.severity for f in findings)
    return {sev: counts.get(sev, 0) for sev in sorted(SEVERITY_RANK, key=SEVERITY_RANK.get, reverse=True)}


def to_json(target, findings, notes=None) -> str:
    payload = {
        "target": target,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "summary": _summary(findings),
        "notes": list(notes or []),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def to_markdown(target, findings, notes=None) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# API Misconfiguration Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Scanned:** {now}",
        f"- **Total findings:** {len(findings)}",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev, count in _summary(findings).items():
        lines.append(f"| {sev.capitalize()} | {count} |")

    if notes:
        lines += ["", "## Scan notes", "", "Results may be incomplete:", ""]
        lines += [f"- {n}" for n in notes]

    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No misconfigurations detected by the enabled checks."
                     + (" (Scan was incomplete, see notes above.)" if notes else ""))
    ordered = sorted(findings, key=lambda f: SEVERITY_RANK[f.severity], reverse=True)
    for i, f in enumerate(ordered, 1):
        lines += [
            f"### {i}. [{f.severity.upper()}] {f.title}",
            "",
            f"- **Endpoint:** `{f.endpoint}`",
            f"- **OWASP:** {f.owasp}",
            f"- **Check:** `{f.check}`",
            "",
            f.detail,
            "",
        ]
        if f.evidence:
            lines += ["Evidence:", "", "```json", json.dumps(f.evidence, indent=2), "```", ""]
    return "\n".join(lines)
