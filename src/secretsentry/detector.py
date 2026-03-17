"""
SecretSentry - Core detection engine
Combines regex pattern matching + Shannon entropy analysis
"""

from __future__ import annotations

import hashlib
import math
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from .config import Config


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        """Convert string to Severity enum."""
        return cls[value.upper()]

    def __lt__(self, other: "Severity") -> bool:
        order = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
        return order[self] < order[other]

    def __le__(self, other: "Severity") -> bool:
        return self == other or self < other


# Severity ordering for sorting (lower number = higher priority)
SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


@dataclass
class SecretMatch:
    """Represents a detected secret."""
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
        """Convert to dictionary for JSON serialization."""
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

    def to_csv_row(self) -> list[str]:
        """Convert to CSV row."""
        return [
            self.rule_id,
            self.secret_type,
            self.severity.value,
            self.file_path,
            str(self.line_number),
            str(round(self.confidence, 2)),
            str(round(self.entropy, 3)),
        ]


# ─── Secret Rules ─────────────────────────────────────────────────────────────

RULES: list[dict] = [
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
SKIP_EXTENSIONS: set[str] = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".pdf", ".webp",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".bin", ".exe", ".dll", ".so", ".dylib",
    ".lock", ".sum", ".mod",  # lock files have high-entropy hashes by design
    ".map",  # source maps
    ".wasm", ".pyc", ".pyo", ".class",
    ".db", ".sqlite", ".sqlite3",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".mkv",
}

# Known false-positive patterns
FALSE_POSITIVE_PATTERNS: list[re.Pattern] = [
    re.compile(r"example|sample|test|dummy|placeholder|your[-_]?key|xxx+|000+", re.I),
    re.compile(r"\$\{.*?\}"),          # template variables  ${MY_SECRET}
    re.compile(r"<[A-Z_]+>"),          # <MY_SECRET>
    re.compile(r"\{\{.*?\}\}"),        # {{ secret }}
    re.compile(r"process\.env\["),     # process.env['KEY']
    re.compile(r"os\.environ"),        # os.environ['KEY']
    re.compile(r"getenv\("),           # getenv('KEY')
]


# ─── Entropy ──────────────────────────────────────────────────────────────────

def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def is_false_positive(value: str) -> bool:
    """Check if a value matches known false-positive patterns."""
    return any(p.search(value) for p in FALSE_POSITIVE_PATTERNS)


def redact(value: str) -> str:
    """Show first 4 and last 4 chars, mask the middle."""
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"


def content_hash(content: str) -> str:
    """Generate a hash of content for caching purposes."""
    return hashlib.sha256(content.encode()).hexdigest()[:16]


# ─── Scanner ──────────────────────────────────────────────────────────────────

class SecretDetector:
    """Secret detection engine using regex patterns and entropy analysis."""

    def __init__(
        self,
        custom_rules: Optional[list[dict]] = None,
        config: Optional["Config"] = None,
    ) -> None:
        """
        Initialize the detector.

        Args:
            custom_rules: Additional rules to include
            config: Configuration object with settings
        """
        self._config = config
        self._rules = list(RULES)

        # Add custom rules from constructor
        if custom_rules:
            self._rules.extend(custom_rules)

        # Add custom rules from config
        if config and config.custom_rules:
            for cr in config.custom_rules:
                self._rules.append({
                    "id": cr.id,
                    "type": cr.type,
                    "severity": Severity.from_string(cr.severity),
                    "pattern": cr.pattern,
                    "entropy_threshold": cr.entropy_threshold,
                    "group": cr.group,
                })

        # Compile patterns
        self._compiled = [
            {**rule, "_re": re.compile(rule["pattern"], re.MULTILINE)}
            for rule in self._rules
        ]

        # Result cache (content_hash -> matches)
        self._cache: dict[str, list[SecretMatch]] = {}

    def scan_content(
        self,
        content: str,
        file_path: str = "<stdin>",
        use_cache: bool = True,
    ) -> list[SecretMatch]:
        """
        Scan content for secrets.

        Args:
            content: Text content to scan
            file_path: Path to file (for reporting)
            use_cache: Whether to use caching

        Returns:
            List of SecretMatch objects
        """
        # Check cache
        if use_cache and self._config and self._config.enable_cache:
            cache_key = f"{file_path}:{content_hash(content)}"
            if cache_key in self._cache:
                return self._cache[cache_key]

        lines = content.splitlines()
        matches: list[SecretMatch] = []
        seen: set[str] = set()  # deduplicate

        # Get config settings
        min_severity = Severity.LOW
        max_findings = 100
        ignore_rules: set[str] = set()

        if self._config:
            min_severity = Severity.from_string(self._config.min_severity)
            max_findings = self._config.max_findings_per_file
            ignore_rules = set(self._config.ignore_rules)

        for rule in self._compiled:
            # Check if rule should be ignored
            if rule["id"] in ignore_rules:
                continue

            # Check if rule severity meets minimum
            if rule["severity"] < min_severity:
                continue

            for m in rule["_re"].finditer(content):
                # Check max findings limit
                if len(matches) >= max_findings:
                    break

                group_idx = rule.get("group", 0)
                try:
                    raw_value = m.group(group_idx)
                except IndexError:
                    raw_value = m.group(0)

                if not raw_value:
                    continue

                # Only apply false-positive filter to generic rules
                if rule["id"] in ("GENERIC_SECRET", "GENERIC_HIGH_ENTROPY"):
                    if is_false_positive(raw_value):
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
                line_number = content[:m.start()].count("\n") + 1
                line_content = lines[line_number - 1] if line_number <= len(lines) else ""

                # Context (2 lines before/after)
                ctx_start = max(0, line_number - 3)
                ctx_end = min(len(lines), line_number + 2)
                context = lines[ctx_start:ctx_end]

                # Confidence: entropy-based heuristic
                e_norm = min(entropy / 6.0, 1.0)
                if rule["id"] != "GENERIC_HIGH_ENTROPY":
                    confidence = 0.5 + (0.5 * e_norm)
                else:
                    confidence = e_norm * 0.7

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

                # Early termination for private key blocks
                if rule["id"] == "PRIVATE_KEY_BLOCK":
                    break

            if len(matches) >= max_findings:
                break

        # Sort by severity
        matches.sort(key=lambda x: SEVERITY_ORDER[x.severity])

        # Cache results
        if use_cache and self._config and self._config.enable_cache:
            cache_key = f"{file_path}:{content_hash(content)}"
            self._cache[cache_key] = matches

        return matches

    def scan_file(self, file_path: str) -> list[SecretMatch]:
        """
        Scan a single file for secrets.

        Args:
            file_path: Path to the file to scan

        Returns:
            List of SecretMatch objects
        """
        p = Path(file_path)

        # Skip by extension
        if p.suffix.lower() in SKIP_EXTENSIONS:
            return []

        # Check if path should be ignored
        if self._config and self._config.should_ignore_path(file_path):
            return []

        # Check file size
        try:
            size = p.stat().st_size
            max_size = self._config.max_file_size if self._config else 1_000_000
            if size > max_size:
                return []
        except OSError:
            return []

        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
            return self.scan_content(content, file_path)
        except (OSError, PermissionError):
            return []

    def scan_files(
        self,
        file_paths: list[str],
        parallel: bool = True,
    ) -> list[SecretMatch]:
        """
        Scan multiple files for secrets.

        Args:
            file_paths: List of file paths to scan
            parallel: Whether to use parallel processing

        Returns:
            Combined list of SecretMatch objects from all files
        """
        if not file_paths:
            return []

        workers = self._config.parallel_workers if self._config else 4

        if not parallel or len(file_paths) < 4 or workers <= 1:
            # Sequential scanning
            all_matches: list[SecretMatch] = []
            for fp in file_paths:
                all_matches.extend(self.scan_file(fp))
            return all_matches

        # Parallel scanning
        all_matches = []
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_path = {
                executor.submit(self.scan_file, fp): fp
                for fp in file_paths
            }
            for future in as_completed(future_to_path):
                try:
                    matches = future.result()
                    all_matches.extend(matches)
                except Exception:
                    # Log error but continue with other files
                    pass

        # Re-sort combined results
        all_matches.sort(key=lambda x: SEVERITY_ORDER[x.severity])
        return all_matches

    def clear_cache(self) -> None:
        """Clear the result cache."""
        self._cache.clear()
