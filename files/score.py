"""
SecretSentry - Hygiene score tracker
Tracks secret detection history and computes a hygiene score.
"""
import json
import time
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import Optional
from .detector import SecretMatch, Severity


SCORE_FILE = Path.home() / ".secretsentry" / "history.json"

SEVERITY_PENALTY = {
    Severity.CRITICAL: 25,
    Severity.HIGH:     15,
    Severity.MEDIUM:    8,
    Severity.LOW:       2,
}


@dataclass
class ScanEvent:
    timestamp: float
    repo: str
    total_secrets: int
    critical: int
    high: int
    medium: int
    low: int
    penalty: int
    blocked: bool  # Was the commit blocked?


def _load_history() -> list[dict]:
    if SCORE_FILE.exists():
        try:
            return json.loads(SCORE_FILE.read_text())
        except Exception:
            return []
    return []


def _save_history(history: list[dict]):
    SCORE_FILE.parent.mkdir(parents=True, exist_ok=True)
    SCORE_FILE.write_text(json.dumps(history, indent=2))


def record_scan(matches: list[SecretMatch], repo: str, blocked: bool):
    by_sev = {s: 0 for s in Severity}
    for m in matches:
        by_sev[m.severity] += 1

    penalty = sum(SEVERITY_PENALTY[s] * count for s, count in by_sev.items())

    event = ScanEvent(
        timestamp=time.time(),
        repo=repo,
        total_secrets=len(matches),
        critical=by_sev[Severity.CRITICAL],
        high=by_sev[Severity.HIGH],
        medium=by_sev[Severity.MEDIUM],
        low=by_sev[Severity.LOW],
        penalty=penalty,
        blocked=blocked,
    )

    history = _load_history()
    history.append(asdict(event))
    # Keep last 500 events
    _save_history(history[-500:])


def compute_score(repo: Optional[str] = None) -> dict:
    """
    Compute hygiene score (0–100) based on recent scan history.
    Higher = cleaner.
    """
    history = _load_history()
    if repo:
        history = [e for e in history if e.get("repo") == repo]

    # Only last 30 days
    cutoff = time.time() - 30 * 86400
    recent = [e for e in history if e["timestamp"] >= cutoff]

    if not recent:
        return {"score": 100, "grade": "A+", "scans": 0, "total_findings": 0}

    total_penalty = sum(e["penalty"] for e in recent)
    total_secrets = sum(e["total_secrets"] for e in recent)
    scans = len(recent)

    # Score decay: penalty reduces score, capped at 0
    raw = max(0, 100 - total_penalty)
    score = round(raw)

    grade = (
        "A+" if score >= 95 else
        "A"  if score >= 90 else
        "B"  if score >= 80 else
        "C"  if score >= 70 else
        "D"  if score >= 60 else "F"
    )

    return {
        "score": score,
        "grade": grade,
        "scans": scans,
        "total_findings": total_secrets,
        "penalty": total_penalty,
    }


def print_score(repo: Optional[str] = None):
    s = compute_score(repo)
    grade_color = (
        "\033[92m" if s["grade"] in ("A+", "A") else
        "\033[93m" if s["grade"] == "B" else
        "\033[91m"
    )
    RESET = "\033[0m"
    BOLD  = "\033[1m"
    print(f"""
{BOLD}🔐 Secret Hygiene Report (last 30 days){RESET}
{'─' * 40}
  Score:    {grade_color}{BOLD}{s['score']}/100  [{s['grade']}]{RESET}
  Scans:    {s['scans']}
  Findings: {s['total_findings']}
  Penalty:  -{s['penalty']} pts
{'─' * 40}
""")
