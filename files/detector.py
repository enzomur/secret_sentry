"""
SecretSentry - Core detection engine
Combines regex pattern matching + Shannon entropy analysis
"""
import re
import math
import json
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class SecretMatch:
    rule_id: str
    secret_type: str
    severity: Severity
    line_number: int
    line_content: str
    matched_value: str
    redacted_value: str
    entropy: float
    confidence: float  # 0.0 - 1.0
    file_path: str
    context_lines: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "type": self.secret_type,
            "severity": self.severity.value,
            "line": self.line_number,
            "matched": self.redacted_value,
            "entropy": round(self.entropy, 3),
            "confidence": round(self.confidence, 2),
            "file": self.file_path,
        }


# ─── Secret Rules ─────────────────────────────────────────────────────────────

RULES = [
    {
        "id": "AWS_ACCESS_KEY",
        "type": "AWS Access Key",
        "severity": Severity.CRITICAL,
        "pattern": r"(?<![A-Z0-9])(AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
        "entropy_threshold": 3.0,
    },
    {
        "id": "AWS_SECRET_KEY",
        "type": "AWS Secret Key",
        "severity": Severity.CRITICAL,
        "pattern": r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+]{40})['\"]",
        "entropy_threshold": 4.5,
        "group": 1,
    },
    {
        "id": "GITHUB_TOKEN",
        "type": "GitHub Token",
        "severity": Severity.CRITICAL,
        "pattern": r"(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}",
        "entropy_threshold": 4.0,
    },
    {
        "id": "GITHUB_FINE_GRAINED",
        "type": "GitHub Fine-Grained Token",
        "severity": Severity.CRITICAL,
        "pattern": r"github_pat_[A-Za-z0-9_]{82}",
        "entropy_threshold": 4.5,
    },
    {
        "id": "STRIPE_SECRET",
        "type": "Stripe Secret Key",
        "severity": Severity.CRITICAL,
        "pattern": r"sk_(live|test)_[A-Za-z0-9]{24,}",
        "entropy_threshold": 4.0,
    },
    {
        "id": "STRIPE_PUBLISHABLE",
        "type": "Stripe Publishable Key",
        "severity": Severity.MEDIUM,
        "pattern": r"pk_(live|test)_[A-Za-z0-9]{24,}",
        "entropy_threshold": 3.5,
    },
    {
        "id": "OPENAI_KEY",
        "type": "OpenAI API Key",
        "severity": Severity.CRITICAL,
        "pattern": r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
        "entropy_threshold": 4.5,
    },
    {
        "id": "OPENAI_KEY_V2",
        "type": "OpenAI API Key (v2)",
        "severity": Severity.CRITICAL,
        "pattern": r"sk-proj-[A-Za-z0-9\-_]{100,}",
        "entropy_threshold": 4.0,
    },
    {
        "id": "ANTHROPIC_KEY",
        "type": "Anthropic API Key",
        "severity": Severity.CRITICAL,
        "pattern": r"sk-ant-[A-Za-z0-9\-_]{95,}",
        "entropy_threshold": 4.5,
    },
    {
        "id": "GOOGLE_API_KEY",
        "type": "Google API Key",
        "severity": Severity.HIGH,
        "pattern": r"AIza[0-9A-Za-z\-_]{35}",
        "entropy_threshold": 3.5,
    },
    {
        "id": "SLACK_TOKEN",
        "type": "Slack Token",
        "severity": Severity.HIGH,
        "pattern": r"xox[baprs]-[A-Za-z0-9\-]{10,}",
        "entropy_threshold": 3.5,
    },
    {
        "id": "SLACK_WEBHOOK",
        "type": "Slack Webhook",
        "severity": Severity.HIGH,
        "pattern": r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
        "entropy_threshold": 3.0,
    },
    {
        "id": "PRIVATE_KEY_BLOCK",
        "type": "Private Key (PEM)",
        "severity": Severity.CRITICAL,
        "pattern": r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----",
        "entropy_threshold": 0.0,  # Pattern alone is sufficient
    },
    {
        "id": "JWT_TOKEN",
        "type": "JSON Web Token",
        "severity": Severity.HIGH,
        "pattern": r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
        "entropy_threshold": 4.0,
    },
    {
        "id": "GENERIC_SECRET",
        "type": "Generic Secret",
        "severity": Severity.MEDIUM,
        "pattern": r"(?i)(secret|password|passwd|api_key|apikey|auth_token|access_token)\s*[=:]\s*['\"]([A-Za-z0-9+/=_\-]{16,})['\"]",
        "entropy_threshold": 3.8,
        "group": 2,
    },
    {
        "id": "GENERIC_HIGH_ENTROPY",
        "type": "High Entropy String",
        "severity": Severity.LOW,
        "pattern": r"['\"]([A-Za-z0-9+/=_\-]{32,})['\"]",
        "entropy_threshold": 5.0,  # Very high threshold to reduce FP
        "group": 1,
    },
]

# Extensions to skip (binary / lock files / etc.)
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".pdf",
    ".zip", ".tar", ".gz", ".bin", ".exe", ".dll", ".so",
    ".lock", ".sum", ".mod",  # lock files have high-entropy hashes by design
    ".map",  # source maps
}

# Known false-positive patterns
FALSE_POSITIVE_PATTERNS = [
    re.compile(r"example|sample|test|dummy|placeholder|your[-_]?key|xxx+|000+", re.I),
    re.compile(r"\$\{.*?\}"),          # template variables  ${MY_SECRET}
    re.compile(r"<[A-Z_]+>"),          # <MY_SECRET>
    re.compile(r"\{\{.*?\}\}"),        # {{ secret }}
]


# ─── Entropy ──────────────────────────────────────────────────────────────────

def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def is_false_positive(value: str) -> bool:
    return any(p.search(value) for p in FALSE_POSITIVE_PATTERNS)


def redact(value: str) -> str:
    """Show first 4 and last 4 chars, mask the middle."""
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"


# ─── Scanner ──────────────────────────────────────────────────────────────────

class SecretDetector:
    def __init__(self, custom_rules: Optional[list] = None):
        self._rules = RULES + (custom_rules or [])
        self._compiled = [
            {**rule, "_re": re.compile(rule["pattern"], re.MULTILINE)}
            for rule in self._rules
        ]

    def scan_content(self, content: str, file_path: str = "<stdin>") -> list[SecretMatch]:
        lines = content.splitlines()
        matches: list[SecretMatch] = []
        seen: set[str] = set()  # deduplicate

        for rule in self._compiled:
            for m in rule["_re"].finditer(content):
                group_idx = rule.get("group", 0)
                try:
                    raw_value = m.group(group_idx)
                except IndexError:
                    raw_value = m.group(0)

                if not raw_value:
                    continue
                # Only apply false-positive filter to generic rules
                if rule["id"] in ("GENERIC_SECRET", "GENERIC_HIGH_ENTROPY") and is_false_positive(raw_value):
                    continue

                entropy = shannon_entropy(raw_value)
                if entropy < rule["entropy_threshold"]:
                    continue

                # Dedup by (rule, value)
                key = f"{rule['id']}:{raw_value}"
                if key in seen:
                    continue
                seen.add(key)

                # Find line number
                line_start = content.rfind("\n", 0, m.start()) + 1
                line_number = content[:m.start()].count("\n") + 1
                line_content = lines[line_number - 1] if line_number <= len(lines) else ""

                # Context (2 lines before/after)
                ctx_start = max(0, line_number - 3)
                ctx_end = min(len(lines), line_number + 2)
                context = lines[ctx_start:ctx_end]

                # Confidence: entropy-based heuristic
                e_norm = min(entropy / 6.0, 1.0)
                confidence = 0.5 + (0.5 * e_norm) if rule["id"] != "GENERIC_HIGH_ENTROPY" else e_norm * 0.7

                matches.append(SecretMatch(
                    rule_id=rule["id"],
                    secret_type=rule["type"],
                    severity=rule["severity"],
                    line_number=line_number,
                    line_content=line_content.strip(),
                    matched_value=raw_value,
                    redacted_value=redact(raw_value),
                    entropy=entropy,
                    confidence=confidence,
                    file_path=file_path,
                    context_lines=context,
                ))

        # Sort by severity
        severity_order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
        matches.sort(key=lambda x: severity_order[x.severity])
        return matches

    def scan_file(self, file_path: str) -> list[SecretMatch]:
        from pathlib import Path
        p = Path(file_path)
        if p.suffix.lower() in SKIP_EXTENSIONS:
            return []
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
            return self.scan_content(content, file_path)
        except (OSError, PermissionError):
            return []
