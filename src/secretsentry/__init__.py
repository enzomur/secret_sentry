"""
SecretSentry - Real-time secret leak detector for local development.

Catches secrets before they hit git with:
- 16+ secret patterns (AWS, GitHub, Stripe, OpenAI, etc.)
- Shannon entropy analysis
- False-positive filtering
- Git pre-commit hook integration
- Hygiene scoring
"""

__version__ = "1.0.0"
__author__ = "SecretSentry Contributors"

from secretsentry.detector import (
    SecretDetector,
    SecretMatch,
    Severity,
    shannon_entropy,
)

__all__ = [
    "__version__",
    "SecretDetector",
    "SecretMatch",
    "Severity",
    "shannon_entropy",
]
